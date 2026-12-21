/**
 * ad-safety.ts - local account-attempt accounting from caller-provided policy data.
 *
 * This module does not probe a domain controller, perform authentication, intercept
 * other tools, or guarantee that an account will not be locked. State is process-local.
 */

export interface DomainPasswordPolicy {
	readonly domain: string;
	readonly lockoutThreshold: number | null;
	readonly lockoutDurationMinutes?: number;
	readonly observationWindowMinutes?: number;
	readonly probedAt: number;
	readonly source: string;
}

export interface AttemptCheckResult {
	readonly allowed: boolean;
	readonly accountKey: string;
	readonly attemptsCount: number;
	readonly maxAllowed: number;
	readonly remainingAttempts: number;
	readonly reason?: string;
}

export class ADSafetyGate {
	private policies = new Map<string, DomainPasswordPolicy>();
	private attemptCounter = new Map<string, number>();

	public getAccountKey(domain: string, username: string): string {
		const cleanDomain = domain.trim().toLowerCase();
		const cleanUser = username.trim().toLowerCase();
		if (!cleanDomain || !cleanUser) throw new Error("domain and username are required");
		return `${cleanDomain}\\${cleanUser}`;
	}

	public registerPolicy(params: {
		domain: string;
		lockoutThreshold: number | null;
		lockoutDurationMinutes?: number;
		observationWindowMinutes?: number;
		source?: string;
	}): DomainPasswordPolicy {
		const domain = params.domain.trim().toLowerCase();
		if (!domain) throw new Error("domain is required");
		if (params.lockoutThreshold !== null && (!Number.isInteger(params.lockoutThreshold) || params.lockoutThreshold < 0)) {
			throw new RangeError("lockoutThreshold must be a non-negative integer or null");
		}
		for (const value of [params.lockoutDurationMinutes, params.observationWindowMinutes]) {
			if (value !== undefined && (!Number.isFinite(value) || value < 0)) {
				throw new RangeError("policy durations must be non-negative finite numbers");
			}
		}
		const policy: DomainPasswordPolicy = {
			domain,
			lockoutThreshold: params.lockoutThreshold,
			lockoutDurationMinutes: params.lockoutDurationMinutes,
			observationWindowMinutes: params.observationWindowMinutes,
			probedAt: Date.now(),
			source: params.source?.trim() || "caller-provided",
		};
		this.policies.set(domain, policy);
		return { ...policy };
	}

	/** Returns the local accounting ceiling, not a guarantee that authentication is safe. */
	public getMaxAllowedAttempts(domain: string): number {
		const cleanDomain = domain.trim().toLowerCase();
		if (!cleanDomain) throw new Error("domain is required");
		const threshold = this.policies.get(cleanDomain)?.lockoutThreshold;
		if (threshold === undefined || threshold === null || threshold <= 2) return 0;
		return threshold - 2;
	}

	public canAttempt(domain: string, username: string): AttemptCheckResult {
		const accountKey = this.getAccountKey(domain, username);
		const attemptsCount = this.attemptCounter.get(accountKey) ?? 0;
		const maxAllowed = this.getMaxAllowedAttempts(domain);
		const remainingAttempts = Math.max(0, maxAllowed - attemptsCount);
		if (attemptsCount >= maxAllowed) {
			return {
				allowed: false,
				accountKey,
				attemptsCount,
				maxAllowed,
				remainingAttempts: 0,
				reason: `[ADSafetyGate] local accounting ceiling reached for '${accountKey}' (${attemptsCount}/${maxAllowed}; ${this.getPolicyThresholdText(domain)})`,
			};
		}
		return { allowed: true, accountKey, attemptsCount, maxAllowed, remainingAttempts };
	}

	/** Records a caller-reported attempt; it does not perform authentication. */
	public recordAttempt(domain: string, username: string): number {
		const check = this.canAttempt(domain, username);
		if (!check.allowed) throw new Error(check.reason);
		const next = check.attemptsCount + 1;
		this.attemptCounter.set(check.accountKey, next);
		return next;
	}

	public getPolicy(domain: string): DomainPasswordPolicy | undefined {
		const policy = this.policies.get(domain.trim().toLowerCase());
		return policy ? { ...policy } : undefined;
	}

	public reset(): void {
		this.policies.clear();
		this.attemptCounter.clear();
	}

	private getPolicyThresholdText(domain: string): string {
		const threshold = this.policies.get(domain.trim().toLowerCase())?.lockoutThreshold;
		return threshold === undefined || threshold === null ? "policy unknown" : `threshold ${threshold}`;
	}
}

export const globalADSafetyGate = new ADSafetyGate();

const AD_SPRAY_TOOLS = new Set(["nxc", "netexec", "kerbrute", "secretsdump", "psexec", "smbexec", "wmiexec", "atexec", "dcomexec", "evil-winrm"]);
const AD_AUTH_FLAGS = new Set(["-p", "--password", "--passwords", "--pass", "-hashes"]);

function isAdToolName(toolId: string): boolean {
	const id = toolId.trim().toLowerCase().replace(/^impacket[-_]/, "");
	return AD_SPRAY_TOOLS.has(toolId.trim().toLowerCase()) || AD_SPRAY_TOOLS.has(id);
}

/**
 * 统一解析并校验 AD/域凭据喷洒安全门禁（同时供 shell 管线与 cli_exec 结构化网关复用）
 */
export function checkADSafetyInvocation(
	gate: ADSafetyGate,
	toolId: string,
	args: readonly string[],
): { block: boolean; reason?: string; accountKey?: string; attemptsCount?: number } {
	const normTool = toolId.trim().toLowerCase();
	if (!isAdToolName(normTool)) return { block: false };

	const lowerArgs = args.map((a) => String(a).trim());
	if (lowerArgs.some((a) => a.toLowerCase() === "--pass-pol")) {
		return { block: false };
	}

	const isKerbruteSpray =
		(normTool === "kerbrute") && lowerArgs.some((a) => /^(?:passwordspray|bruteuser)$/i.test(a));
	const hasAuthFlag = lowerArgs.some((a) => {
		const rawFlag = a.split("=")[0];
		return AD_AUTH_FLAGS.has(rawFlag.toLowerCase()) || rawFlag === "-H";
	});
	if (!hasAuthFlag && !isKerbruteSpray) {
		return { block: false };
	}

	let rawUser = "";
	let rawPass: string | undefined;
	let explicitDomain = "";
	let targetHostFallback = "";
	let isUserList = isKerbruteSpray;
	const isLocalAuth = lowerArgs.some((a) => a.toLowerCase() === "--local-auth");

	for (let i = 0; i < lowerArgs.length; i++) {
		const tok = lowerArgs[i];
		const eqIdx = tok.indexOf("=");
		const head = (eqIdx > 0 ? tok.slice(0, eqIdx) : tok).toLowerCase();
		const nextVal = eqIdx > 0 ? tok.slice(eqIdx + 1) : (i + 1 < lowerArgs.length ? lowerArgs[i + 1] : "");

		if (head === "-u" || head === "--user" || head === "--users") {
			rawUser = nextVal;
			if (head === "--users") isUserList = true;
			if (eqIdx === -1) i++;
			continue;
		}
		if (head === "-d" || head === "--domain") {
			explicitDomain = nextVal;
			if (eqIdx === -1) i++;
			continue;
		}
		if (AD_AUTH_FLAGS.has(head) || tok.split("=")[0] === "-H") {
			rawPass = nextVal;
			if (eqIdx === -1) i++;
			continue;
		}
		if (!tok.startsWith("-") && !targetHostFallback) {
			const atIdx = tok.indexOf("@");
			if (atIdx > 0 && /[:/\\]/.test(tok.slice(0, atIdx))) {
				const credsPart = tok.slice(0, atIdx).split(":")[0];
				if (!rawUser && credsPart) rawUser = credsPart;
				targetHostFallback = tok.slice(atIdx + 1);
			} else if (/(?:\d{1,3}\.){3}\d{1,3}|^[a-z0-9][a-z0-9-]*\.[a-z]{2,}$/i.test(tok)) {
				targetHostFallback = tok;
			}
		}
	}

	if (isKerbruteSpray && !rawUser) {
		const sprayIdx = lowerArgs.findIndex((a) => /^(?:passwordspray|bruteuser)$/i.test(a));
		const nonFlags = lowerArgs.slice(sprayIdx + 1).filter((a) => !a.startsWith("-"));
		if (nonFlags.length > 0) rawUser = nonFlags[0];
	}

	if (rawUser === "" && rawPass === "" && !isUserList) {
		return { block: false };
	}

	if (!rawUser) {
		rawUser = isUserList ? "__userlist__" : "__unspecified_user__";
	}
	if (/\.(?:txt|lst|csv|users?)$/i.test(rawUser) || rawUser.startsWith("@")) {
		isUserList = true;
	}

	if (isLocalAuth && !explicitDomain && !isUserList) {
		return { block: false };
	}

	let domain = explicitDomain;
	let user = rawUser.replace(/^@/, "");
	const slashParts = user.split(/[\\/]/);
	if (slashParts.length === 2) {
		if (!domain) domain = slashParts[0];
		user = slashParts[1];
	} else {
		const upnIdx = user.indexOf("@");
		if (upnIdx > 0) {
			if (!domain) domain = user.slice(upnIdx + 1);
			user = user.slice(0, upnIdx);
		}
	}
	if (!domain) {
		domain = targetHostFallback || "_default_domain";
	}
	if (isUserList) {
		const baseList = user.split(/[\\/]/).pop() || "list";
		user = `__userlist__:${baseList}`;
	}

	const check = gate.canAttempt(domain, user);
	if (!check.allowed) {
		return { block: true, reason: check.reason, accountKey: check.accountKey };
	}
	const attemptsCount = gate.recordAttempt(domain, user);
	return { block: false, accountKey: check.accountKey, attemptsCount };
}
