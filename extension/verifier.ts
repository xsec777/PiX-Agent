/**
 * verifier.ts — 候选漏洞二次差分自动复测校验器 (Differential Finding Verifier)
 *
 * 核心哲学（借鉴 ARTEX Retester 与 LuaN1ao 因果推理）：
 *   “大模型极易因单次网络抖动、偶发 500 报错或通用 403 页面产生假阳性幻觉”
 *
 * 核心机制：
 * 1. 当模型发现疑似漏洞（SQLi/未授权/逻辑绕过）时，触发机械化二次真假特征反转探测；
 * 2. 自动化发送 Baseline 请求与 Inverted 异常请求，比对：
 *    - 状态码差分 (HTTP Status Diff)
 *    - 响应体长度波动率 (Length Delta > 15%)
 *    - 报错与回显关键词指纹 (Regex Keyword Signatures)
 *    - 时延差分 (Time Delay > 4000ms 用于时间盲注实证)；
 * 3. 差分坐实后，自动格式化并输出不可篡改的 evidenceRequest 与 evidenceResponse，
 *    供 record_fact / update_endpoint 直接绑定存证。
 */

import net from "node:net";
import tls from "node:tls";
import { findRouteForIp } from "./state.ts";
import { sanitizeUrl } from "./redaction.ts";
import { runResponseHygieneGate, sanitizeEvidenceText } from "./pii-masker.ts";
import { shouldMaskByDefault } from "./runtime-config.ts";

export type ProbeHttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";

export interface VerificationProbe {
	targetUrl: string;
	method?: ProbeHttpMethod;
	vulnType: "sqli_boolean" | "sqli_time" | "auth_bypass" | "idor" | "generic";
	truePayload: string;
	falsePayload?: string;
	/** 支持任意 Header/Cookie 占位符 {{PAYLOAD}} 注入 */
	headers?: Record<string, string>;
	/** 支持 POST/PUT/PATCH JSON 或表单 {{PAYLOAD}} 模板注入 */
	bodyTemplate?: string;
	/** 可选显式 SOCKS5 跳板代理 (如 socks5://127.0.0.1:1080)；省略时自动匹配 active pivot 路由 */
	socksProxy?: string;
}

export interface VerificationVerdict {
	reproduced: boolean;
	verdict: "confirmed" | "inconclusive" | "rejected";
	confidence: "high" | "medium" | "low";
	summary: string;
	evidenceRequest?: string;
	evidenceResponse?: string;
	diffSignature?: string;
	statusCode?: number;
	blockedByWaf?: boolean;
}

/** 常见 SQL 数据库报错特征指纹库 */
const SQL_ERROR_PATTERNS = [
	/you have an error in your sql syntax/i,
	/warning: mysql_/i,
	/unclosed quotation mark after the character string/i,
	/quoted string not properly terminated/i,
	/pg_query\(\): query failed/i,
	/sqlite3::query/i,
	/microsoft ole db provider for sql server/i,
	/ora-00933: sql command not properly ended/i,
];

function sanitizeVerdict(verdict: VerificationVerdict): VerificationVerdict {
	if (!shouldMaskByDefault()) return verdict;
	return {
		...verdict,
		summary: sanitizeEvidenceText(verdict.summary),
		diffSignature: verdict.diffSignature ? sanitizeEvidenceText(verdict.diffSignature) : undefined,
		evidenceRequest: verdict.evidenceRequest ? sanitizeEvidenceText(verdict.evidenceRequest) : undefined,
		evidenceResponse: verdict.evidenceResponse ? runResponseHygieneGate(verdict.evidenceResponse).sanitized : undefined,
	};
}

function normalizeVolatileResponseNoise(body: string): string {
	return body
		.replace(/\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?/g, "<TS>")
		.replace(/\b\d{10,13}\b/g, "<EPOCH>")
		.replace(/\b[a-f0-9]{16,64}\b/gi, "<HEX>");
}

/** 评估两次 HTTP 探针响应的机械差分 */
export function evaluateDifferential(
	probe: VerificationProbe,
	trueResp: { status: number; body: string; timeMs: number },
	falseResp?: { status: number; body: string; timeMs: number },
): VerificationVerdict {
	const safeTargetUrl = shouldMaskByDefault() ? sanitizeUrl(probe.targetUrl) : probe.targetUrl;
	// 1. 时间盲注机械差分判定（强制存在对照组基线，消除单次偶发抖动误报）
	if (probe.vulnType === "sqli_time") {
		if (!falseResp) {
			return sanitizeVerdict({
				reproduced: false,
				verdict: "inconclusive",
				confidence: "low",
				summary: `缺少对照组基线响应（trueResp=${trueResp.timeMs}ms），单次耗时不能确证时间盲注`,
			});
		}
		const delayThresholdMs = 4000;
		if (trueResp.timeMs >= delayThresholdMs) {
			const baselineTime = falseResp.timeMs;
			if (trueResp.timeMs - baselineTime >= 3500) {
				return sanitizeVerdict({
					reproduced: true,
					verdict: "confirmed",
					confidence: "high",
					summary: `时间盲注差分坐实：延时探针触发 ${trueResp.timeMs}ms (基线: ${baselineTime}ms，有效时延差 > 3500ms)`,
					diffSignature: `TimeDelay_${trueResp.timeMs}ms_vs_${baselineTime}ms`,
					evidenceRequest: `${probe.method || "GET"} ${safeTargetUrl} (Payload: ${probe.truePayload})`,
					evidenceResponse: `HTTP ${trueResp.status} OK [Time: ${trueResp.timeMs}ms, 确认达到强制延时阈值]`,
				});
			}
		}
		return sanitizeVerdict({
			reproduced: false,
			verdict: "inconclusive",
			confidence: "low",
			summary: `时延未达预期：探测时延 ${trueResp.timeMs}ms (基线 ${falseResp.timeMs}ms) 未突破差分阈值`,
		});
	}

	// 2. 报错注入指纹匹配（对照 falseResp 排除页面固有静态 SQL 报错）
	for (const pat of SQL_ERROR_PATTERNS) {
		if (pat.test(trueResp.body) && (!falseResp || !pat.test(falseResp.body))) {
			const hit = trueResp.body.match(pat)?.[0] || "SQL Error";
			return sanitizeVerdict({
				reproduced: true,
				verdict: "confirmed",
				confidence: "high",
				summary: `数据库底层报错特征确证：命中差分指纹「${hit}」`,
				diffSignature: `SQL_Error_Pattern_${hit.slice(0, 20)}`,
				evidenceRequest: `${probe.method || "GET"} ${safeTargetUrl} (Payload: ${probe.truePayload})`,
				evidenceResponse: `HTTP ${trueResp.status}\n${trueResp.body.slice(0, 300)}...`,
			});
		}
	}

	// 3. 布尔盲注 / 逻辑绕过 真假差分比对 (True vs False)
	if (falseResp) {
		const statusDiff = trueResp.status !== falseResp.status;
		const normTrue = normalizeVolatileResponseNoise(trueResp.body);
		const normFalse = normalizeVolatileResponseNoise(falseResp.body);
		const lenDiff = Math.abs(normTrue.length - normFalse.length);
		const minNormLen = Math.min(normTrue.length, normFalse.length);
		const maxNormLen = Math.max(normTrue.length, normFalse.length);
		const baseLen = Math.max(1, normFalse.length);
		const changeRate = (lenDiff / baseLen) * 100;
		const meaningfulDelta = minNormLen === 0 ? maxNormLen >= 4 : lenDiff >= 12;

		// 状态码差分 (例如 200 vs 403 / 500)
		if (statusDiff && (trueResp.status === 200 || falseResp.status === 200)) {
			return sanitizeVerdict({
				reproduced: true,
				verdict: "confirmed",
				confidence: "high",
				summary: `状态码显式差分坐实：真探针返回 HTTP ${trueResp.status}，假探针返回 HTTP ${falseResp.status}`,
				diffSignature: `StatusDiff_${trueResp.status}_vs_${falseResp.status}`,
				evidenceRequest: `[TRUE] ${safeTargetUrl} (Payload: ${probe.truePayload})\n[FALSE] (Payload: ${probe.falsePayload})`,
				evidenceResponse: `[TRUE HTTP ${trueResp.status}] 长度 ${trueResp.body.length} 字节\n[FALSE HTTP ${falseResp.status}] 长度 ${falseResp.body.length} 字节`,
			});
		}

		// 响应体归一化有效长度波动率 >= 20% 且绝对差值达最小阈值
		if (changeRate >= 20 && meaningfulDelta) {
			return sanitizeVerdict({
				reproduced: true,
				verdict: "confirmed",
				confidence: "medium",
				summary: `布尔内容差分坐实：真假探针有效长度变化率达 ${changeRate.toFixed(1)}% (真: ${trueResp.body.length}B, 假: ${falseResp.body.length}B)`,
				diffSignature: `LengthChange_${changeRate.toFixed(1)}%`,
				evidenceRequest: `[TRUE] ${safeTargetUrl}\nPayload: ${probe.truePayload}`,
				evidenceResponse: `[TRUE Length] ${trueResp.body.length} Bytes vs [FALSE Length] ${falseResp.body.length} Bytes`,
			});
		}

		// 两次有效正文完全一致，说明参数被无害化过滤或仅存在动态时间戳/Nonce噪声
		if (!statusDiff && lenDiff === 0) {
			return sanitizeVerdict({
				reproduced: false,
				verdict: "rejected",
				confidence: "high",
				summary: "真假探针响应完全对称一致，未发现任何逻辑分支分化，漏洞被有效防御",
			});
		}
	}

	return sanitizeVerdict({
		reproduced: false,
		verdict: "inconclusive",
		confidence: "low",
		summary: "响应差分未达到确定性门槛（无状态码分化且长度波动 < 20%），建议流转至 bypassing 深入变异",
	});
}

const MAX_PROBE_BODY_BYTES = 256 * 1024;

function buildProbeTarget(probe: VerificationProbe, payload: string): { url: string; body?: string } {
	const method: ProbeHttpMethod = probe.method || "GET";
	const parsed = new URL(probe.targetUrl);
	if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
		throw new Error(`不支持的协议: ${parsed.protocol}`);
	}
	if (method === "GET" || method === "HEAD") {
		if (probe.targetUrl.includes("{{PAYLOAD}}")) {
			return { url: probe.targetUrl.replace(/\{\{PAYLOAD\}\}/g, encodeURIComponent(payload)) };
		}
		const sep = probe.targetUrl.includes("?") ? "&" : "?";
		return { url: `${probe.targetUrl}${sep}probe=${encodeURIComponent(payload)}` };
	}
	const targetUrl = probe.targetUrl.includes("{{PAYLOAD}}")
		? probe.targetUrl.replace(/\{\{PAYLOAD\}\}/g, encodeURIComponent(payload))
		: probe.targetUrl;
	if (probe.bodyTemplate) {
		return {
			url: targetUrl,
			body: probe.bodyTemplate.includes("{{PAYLOAD}}")
				? probe.bodyTemplate.replace(/\{\{PAYLOAD\}\}/g, payload)
				: `${probe.bodyTemplate}${payload}`,
		};
	}
	return { url: targetUrl, body: payload };
}

async function readBodyCapped(res: Response, maxBytes = MAX_PROBE_BODY_BYTES): Promise<string> {
	if (!res.body || typeof res.body.getReader !== "function") {
		const txt = await res.text();
		return txt.length > maxBytes ? txt.slice(0, maxBytes) : txt;
	}
	const reader = res.body.getReader();
	const decoder = new TextDecoder();
	let out = "";
	let total = 0;
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done || !value) break;
			const remaining = maxBytes - total;
			if (remaining <= 0) break;
			const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
			out += decoder.decode(slice, { stream: true });
			total += slice.byteLength;
			if (total >= maxBytes) {
				await reader.cancel().catch(() => {});
				break;
			}
		}
		out += decoder.decode();
	} finally {
		reader.releaseLock();
	}
	return out;
}

function buildProbeHeaders(
	headers: Record<string, string> | undefined,
	payload: string,
	method: ProbeHttpMethod,
	body: string | undefined,
): Record<string, string> | undefined {
	const merged: Record<string, string> = {};
	if (headers) {
		for (const [k, v] of Object.entries(headers)) {
			merged[k] = v.includes("{{PAYLOAD}}") ? v.replace(/\{\{PAYLOAD\}\}/g, payload) : v;
		}
	}
	if (method !== "GET" && method !== "HEAD" && body !== undefined) {
		const hasContentType = Object.keys(merged).some((k) => k.toLowerCase() === "content-type");
		if (!hasContentType) {
			const trimmed = body.trim();
			merged["Content-Type"] =
				trimmed.startsWith("{") || trimmed.startsWith("[")
					? "application/json"
					: "application/x-www-form-urlencoded";
		}
	}
	return Object.keys(merged).length > 0 ? merged : undefined;
}

function formatProbeWireRequest(
	method: ProbeHttpMethod,
	urlStr: string,
	headers: Record<string, string> | undefined,
	body: string | undefined,
): string {
	try {
		const u = new URL(urlStr);
		const lines = [`${method} ${u.pathname}${u.search} HTTP/1.1`, `Host: ${u.host}`];
		if (headers) {
			for (const [k, v] of Object.entries(headers)) {
				if (k.toLowerCase() !== "host") lines.push(`${k}: ${v}`);
			}
		}
		return `${lines.join("\r\n")}\r\n\r\n${body ?? ""}`;
	} catch {
		return `${method} ${urlStr}`;
	}
}

function parseSocksProxy(proxyStr: string): { host: string; port: number } {
	const cleaned = proxyStr.trim().replace(/^socks5h?:\/\//i, "");
	const [host, portStr] = cleaned.split(":");
	const port = Number.parseInt(portStr || "1080", 10);
	if (!host || Number.isNaN(port) || port <= 0 || port > 65535) {
		throw new Error(`无效的 SOCKS5 代理地址: ${proxyStr}`);
	}
	return { host, port };
}

function resolveSocks5Target(probe: VerificationProbe, targetUrl: URL): { host: string; port: number } | null {
	if (probe.socksProxy) {
		return parseSocksProxy(probe.socksProxy);
	}
	const route = findRouteForIp(targetUrl.hostname);
	if (route && route.tunnelType === "socks5" && route.status === "active" && route.localListenPort > 0) {
		return { host: "127.0.0.1", port: route.localListenPort };
	}
	return null;
}

function decodeChunkedBody(raw: string): string {
	let pos = 0;
	let out = "";
	let parsedAny = false;
	while (pos < raw.length) {
		const crlf = raw.indexOf("\r\n", pos);
		if (crlf < 0) break;
		const hexSize = raw.slice(pos, crlf).split(";")[0].trim();
		const size = Number.parseInt(hexSize, 16);
		if (Number.isNaN(size) || size < 0) break;
		parsedAny = true;
		if (size === 0) break;
		pos = crlf + 2;
		out += raw.slice(pos, pos + size);
		pos += size + 2;
	}
	return parsedAny ? out : raw;
}

function encodeSocks5Ipv6(ipv6: string): Buffer | null {
	const halves = ipv6.split("::");
	if (halves.length > 2) return null;
	const parsePart = (part: string): number[] | null => {
		if (!part) return [];
		const segs = part.split(":");
		const words: number[] = [];
		for (let i = 0; i < segs.length; i++) {
			const seg = segs[i];
			if (seg.includes(".") && i === segs.length - 1) {
				const octets = seg.split(".").map((n) => Number.parseInt(n, 10));
				if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
				words.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
			} else {
				if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return null;
				words.push(Number.parseInt(seg, 16));
			}
		}
		return words;
	};
	const left = parsePart(halves[0]);
	const right = halves.length === 2 ? parsePart(halves[1]) : [];
	if (!left || !right) return null;
	const zeroFill = halves.length === 2 ? 8 - left.length - right.length : 0;
	if (halves.length === 2 ? zeroFill < 0 : left.length !== 8) return null;
	const fullWords = halves.length === 2 ? [...left, ...new Array(zeroFill).fill(0), ...right] : left;
	const out = Buffer.alloc(17);
	out[0] = 0x04;
	for (let i = 0; i < 8; i++) {
		out.writeUInt16BE(fullWords[i], 1 + i * 2);
	}
	return out;
}

async function sendViaSocks5(
	urlObj: URL,
	method: ProbeHttpMethod,
	headers: Record<string, string> | undefined,
	body: string | undefined,
	proxy: { host: string; port: number },
	timeoutMs: number,
): Promise<{ status: number; body: string; timeMs: number }> {
	const start = Date.now();
	const targetPort = urlObj.port
		? Number.parseInt(urlObj.port, 10)
		: urlObj.protocol === "https:"
			? 443
			: 80;
	const bareHost = urlObj.hostname.replace(/^\[|\]$/g, "");

	return await new Promise((resolve, reject) => {
		let settled = false;
		const socket = net.createConnection({ host: proxy.host, port: proxy.port });
		let buf = Buffer.alloc(0);
		let stage: "greeting" | "connect" | "http" = "greeting";
		let transport: net.Socket = socket;
		let httpChunks: Buffer[] = [];
		let httpBytes = 0;

		const timer = setTimeout(() => {
			if (settled) return;
			settled = true;
			transport.destroy();
			socket.destroy();
			reject(new Error(`SOCKS5 probe timeout after ${timeoutMs}ms`));
		}, timeoutMs);

		const fail = (err: Error) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			transport.destroy();
			socket.destroy();
			reject(err);
		};

		const finishHttp = () => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			const rawHttp = Buffer.concat(httpChunks).toString("utf8");
			const sep = rawHttp.indexOf("\r\n\r\n");
			if (sep < 0) {
				reject(new Error("Malformed HTTP response over SOCKS5"));
				return;
			}
			const headerBlock = rawHttp.slice(0, sep);
			let respBody = rawHttp.slice(sep + 4);
			const statusMatch = /^HTTP\/[0-9.]+\s+(\d{3})/i.exec(headerBlock.split("\r\n")[0] || "");
			const status = statusMatch ? Number.parseInt(statusMatch[1], 10) : 0;
			if (/transfer-encoding:\s*chunked/i.test(headerBlock)) {
				respBody = decodeChunkedBody(respBody);
			}
			resolve({
				status,
				body: respBody.slice(0, MAX_PROBE_BODY_BYTES),
				timeMs: Date.now() - start,
			});
		};

		const onHandshakeClose = () => {
			fail(new Error("SOCKS5 proxy closed connection during handshake"));
		};

		const sendHttpRequest = (streamSocket: net.Socket, leftover?: Buffer) => {
			stage = "http";
			transport = streamSocket;
			socket.off("close", onHandshakeClose);
			if (leftover && leftover.length > 0) {
				httpChunks.push(leftover);
				httpBytes += leftover.length;
			}
			streamSocket.on("data", (chunk: Buffer) => {
				if (httpBytes < MAX_PROBE_BODY_BYTES + 16384) {
					httpChunks.push(chunk);
					httpBytes += chunk.length;
				}
				if (httpBytes >= MAX_PROBE_BODY_BYTES + 16384) {
					streamSocket.destroy();
					finishHttp();
				}
			});
			streamSocket.once("end", finishHttp);
			streamSocket.once("close", finishHttp);
			streamSocket.off("error", fail);
			streamSocket.once("error", fail);

			const reqHeaders: Record<string, string> = { ...(headers ?? {}) };
			if (body !== undefined && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === "content-length")) {
				reqHeaders["Content-Length"] = String(Buffer.byteLength(body, "utf8"));
			}
			reqHeaders["Connection"] = "close";
			const wire = formatProbeWireRequest(method, urlObj.toString(), reqHeaders, body);
			streamSocket.write(wire);
		};

		socket.once("connect", () => {
			socket.write(Buffer.from([0x05, 0x01, 0x00]));
		});
		socket.once("close", onHandshakeClose);
		socket.once("error", fail);

		const onHandshakeData = (chunk: Buffer) => {
			buf = Buffer.concat([buf, chunk]);
			if (stage === "greeting") {
				if (buf.length < 2) return;
				if (buf[0] !== 0x05 || buf[1] !== 0x00) {
					fail(new Error(`SOCKS5 auth negotiation failed (${buf[0]}/${buf[1]})`));
					return;
				}
				buf = buf.subarray(2);
				stage = "connect";
				const ipv6Buf = net.isIPv6(bareHost) ? encodeSocks5Ipv6(bareHost) : null;
				const addrBuf = net.isIPv4(bareHost)
					? Buffer.from([0x01, ...bareHost.split(".").map((n) => Number.parseInt(n, 10))])
					: ipv6Buf ??
						Buffer.concat([
							Buffer.from([0x03, Buffer.byteLength(bareHost, "utf8")]),
							Buffer.from(bareHost, "utf8"),
						]);
				const portBuf = Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]);
				socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrBuf, portBuf]));
			}
			if (stage === "connect") {
				if (buf.length < 4) return;
				const atyp = buf[3];
				const needed = atyp === 0x01 ? 10 : atyp === 0x04 ? 22 : atyp === 0x03 ? (buf.length >= 5 ? 7 + buf[4] : 999) : -1;
				if (needed < 0) {
					fail(new Error(`Unsupported SOCKS5 ATYP: ${atyp}`));
					return;
				}
				if (buf.length < needed) return;
				if (buf[0] !== 0x05 || buf[1] !== 0x00) {
					fail(new Error(`SOCKS5 CONNECT rejected (REP=${buf[1]})`));
					return;
				}
				const leftover = buf.subarray(needed);
				socket.off("data", onHandshakeData);
				if (urlObj.protocol === "https:") {
					socket.off("close", onHandshakeClose);
					const tlsSock = tls.connect({
						socket,
						servername: net.isIP(bareHost) ? undefined : bareHost,
						rejectUnauthorized: false,
					});
					tlsSock.once("error", fail);
					tlsSock.once("secureConnect", () => {
						sendHttpRequest(tlsSock);
					});
					if (leftover.length > 0) tlsSock.unshift(leftover);
				} else {
					sendHttpRequest(socket, leftover);
				}
			}
		};
		socket.on("data", onHandshakeData);
	});
}

async function sendSingleProbe(
	probe: VerificationProbe,
	payload: string,
	timeoutMs = 10000,
): Promise<{ status: number; body: string; timeMs: number; finalUrl: string; headers?: Record<string, string>; reqBody?: string }> {
	const method: ProbeHttpMethod = probe.method || "GET";
	const built = buildProbeTarget(probe, payload);
	const parsedUrl = new URL(built.url);
	const bodyPayload = method === "GET" || method === "HEAD" ? undefined : built.body;
	const headers = buildProbeHeaders(probe.headers, payload, method, bodyPayload);

	const socksTarget = resolveSocks5Target(probe, parsedUrl);
	if (socksTarget) {
		const sockResp = await sendViaSocks5(parsedUrl, method, headers, bodyPayload, socksTarget, timeoutMs);
		return { ...sockResp, finalUrl: built.url, headers, reqBody: bodyPayload };
	}

	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	const start = Date.now();
	try {
		const res = await fetch(built.url, {
			method,
			headers,
			body: bodyPayload,
			redirect: "manual",
			signal: controller.signal,
		});
		const respBody = await readBodyCapped(res, MAX_PROBE_BODY_BYTES);
		return { status: res.status, body: respBody, timeMs: Date.now() - start, finalUrl: built.url, headers, reqBody: bodyPayload };
	} finally {
		clearTimeout(timer);
	}
}

/**
 * 主动执行真假双探针 HTTP 请求并计算机械差分（支持 Header/Body 占位符与 SOCKS5 隧道透传）
 */
export async function executeDifferentialProbe(
	probe: VerificationProbe,
	timeoutMs = 10000,
): Promise<VerificationVerdict> {
	try {
		const trueResp = await sendSingleProbe(probe, probe.truePayload, timeoutMs);
		const falseResp = probe.falsePayload !== undefined
			? await sendSingleProbe(probe, probe.falsePayload, timeoutMs)
			: undefined;
		const verdict = evaluateDifferential(probe, trueResp, falseResp);
		const isWaf =
			trueResp.status === 403 &&
			/\b(?:waf|cloudflare|imperva|safeline|mod_security|forbidden|access denied|blocked)\b/i.test(trueResp.body);
		if (verdict.reproduced) {
			const method: ProbeHttpMethod = probe.method || "GET";
			return sanitizeVerdict({
				...verdict,
				statusCode: trueResp.status,
				blockedByWaf: isWaf,
				evidenceRequest: formatProbeWireRequest(method, trueResp.finalUrl, trueResp.headers, trueResp.reqBody),
			});
		}
		return sanitizeVerdict({
			...verdict,
			statusCode: trueResp.status,
			blockedByWaf: isWaf,
		});
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err);
		return sanitizeVerdict({
			reproduced: false,
			verdict: "inconclusive",
			confidence: "low",
			diffSignature: "ProbeError",
			summary: `主动 HTTP 探针请求异常（已降级为待复核）: ${msg}`,
		});
	}
}
