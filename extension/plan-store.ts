/**
 * plan-store.ts — 跨轮依赖型攻击链路待办引擎 (Dependency-Aware AttackPlan)
 *
 * 核心职责：
 * 1. 维护具备前置依赖 (`dependsOn`) 与交付证据门禁 (`requiredEvidence`) 的 DAG 攻击计划；
 * 2. 防止长链路乱序推进：未满足全部前置步骤时禁止置为 `in_progress` / `completed`；循环依赖与悬空依赖硬拦截；
 * 3. 为 `rules.ts` 提供紧凑摘要投影，每轮提示当前就绪可执行步骤与阻塞前置条件。
 */

import { getState } from "./state.ts";

export type PlanStepStatus = "pending" | "in_progress" | "completed" | "blocked" | "skipped";

export interface AttackPlanStep {
	id: string;
	title: string;
	objective: string;
	dependsOn: string[];
	requiredEvidence?: string;
	targetEndpoints?: string[];
	assignedWorkerId?: string;
	status: PlanStepStatus;
	evidenceSummary?: string;
	blockedReason?: string;
	createdAt: string;
	updatedAt: string;
}

export interface AddPlanStepInput {
	id?: string;
	title: string;
	objective: string;
	dependsOn?: string[];
	requiredEvidence?: string;
	targetEndpoints?: string[];
}

export interface UpdatePlanStepInput {
	title?: string;
	objective?: string;
	dependsOn?: string[];
	requiredEvidence?: string;
	targetEndpoints?: string[];
	assignedWorkerId?: string;
	status?: PlanStepStatus;
	evidenceSummary?: string;
	blockedReason?: string;
}

export interface PlanMutationResult {
	ok: boolean;
	step?: AttackPlanStep;
	steps?: AttackPlanStep[];
	error?: string;
	unsatisfiedDependencies?: string[];
}

function getPlanList(): AttackPlanStep[] {
	const state = getState();
	state.attackPlan ??= [];
	return state.attackPlan;
}

function nextPlanStepId(list: readonly AttackPlanStep[]): string {
	let max = 0;
	for (const s of list) {
		const m = /^step_(\d+)$/.exec(s.id);
		if (m) {
			const n = Number.parseInt(m[1], 10);
			if (n > max) max = n;
		}
	}
	return `step_${Math.max(max, list.length) + 1}`;
}

function detectPlanCycle(steps: readonly AttackPlanStep[]): string[] | null {
	const map = new Map<string, AttackPlanStep>();
	for (const s of steps) map.set(s.id, s);

	const color = new Map<string, number>(); // 0=unvisited, 1=visiting, 2=done
	const stack: string[] = [];

	function dfs(id: string): string[] | null {
		color.set(id, 1);
		stack.push(id);
		const step = map.get(id);
		for (const dep of step?.dependsOn ?? []) {
			if (dep === id) return [...stack, dep];
			const state = color.get(dep) ?? 0;
			if (state === 1) {
				const idx = stack.indexOf(dep);
				return [...stack.slice(Math.max(0, idx)), dep];
			}
			if (state === 0 && map.has(dep)) {
				const cycle = dfs(dep);
				if (cycle) return cycle;
			}
		}
		stack.pop();
		color.set(id, 2);
		return null;
	}

	for (const s of steps) {
		if ((color.get(s.id) ?? 0) === 0) {
			const cycle = dfs(s.id);
			if (cycle) return cycle;
		}
	}
	return null;
}

export function isDependencySettled(status: PlanStepStatus): boolean {
	return status === "completed" || status === "skipped";
}

export function getUnsatisfiedDependencies(step: AttackPlanStep, allSteps: readonly AttackPlanStep[] = getPlanList()): string[] {
	const map = new Map<string, AttackPlanStep>();
	for (const s of allSteps) map.set(s.id, s);
	const missing: string[] = [];
	for (const depId of step.dependsOn) {
		const dep = map.get(depId);
		if (!dep || !isDependencySettled(dep.status)) {
			missing.push(dep ? `${depId}(${dep.status})` : `${depId}(missing)`);
		}
	}
	return missing;
}

export function addPlanStep(input: AddPlanStepInput): PlanMutationResult {
	return addPlanSteps([input]);
}

/**
 * 批量新增规划步骤（支持同批内互相 dependsOn 引用），并原子校验悬空与环依赖
 */
export function addPlanSteps(inputs: readonly AddPlanStepInput[]): PlanMutationResult {
	if (!inputs.length) {
		return { ok: false, error: "至少需要提供一个规划步骤。" };
	}

	const list = getPlanList();
	const simulated = list.map((s) => ({ ...s, dependsOn: [...s.dependsOn] }));
	const created: AttackPlanStep[] = [];
	const now = new Date().toISOString();

	for (const input of inputs) {
		const title = String(input.title ?? "").trim();
		const objective = String(input.objective ?? "").trim();
		if (!title || !objective) {
			return { ok: false, error: "步骤 title 和 objective 均不能为空。" };
		}
		const id = (input.id && input.id.trim()) || nextPlanStepId(simulated);
		if (simulated.some((s) => s.id === id)) {
			return { ok: false, error: `规划步骤 ID「${id}」已存在，请使用唯一 ID。` };
		}
		const dependsOn = Array.from(new Set((input.dependsOn ?? []).map((d) => d.trim()).filter(Boolean)));
		if (dependsOn.includes(id)) {
			return { ok: false, error: `步骤「${id}」不能依赖自身。` };
		}
		const step: AttackPlanStep = {
			id,
			title,
			objective,
			dependsOn,
			...(input.requiredEvidence?.trim() ? { requiredEvidence: input.requiredEvidence.trim() } : {}),
			...(input.targetEndpoints?.length ? { targetEndpoints: [...input.targetEndpoints] } : {}),
			status: "pending",
			createdAt: now,
			updatedAt: now,
		};
		simulated.push(step);
		created.push(step);
	}

	const knownIds = new Set(simulated.map((s) => s.id));
	for (const step of created) {
		const unknown = step.dependsOn.filter((d) => !knownIds.has(d));
		if (unknown.length > 0) {
			return { ok: false, error: `步骤「${step.id}」存在未知前置依赖: ${unknown.join(", ")}` };
		}
	}

	const cycle = detectPlanCycle(simulated);
	if (cycle) {
		return { ok: false, error: `检测到循环依赖 (${cycle.join(" -> ")})，拒绝入账。` };
	}

	list.push(...created);
	return { ok: true, step: created[0], steps: created };
}

export function updatePlanStep(id: string, update: UpdatePlanStepInput): PlanMutationResult {
	const list = getPlanList();
	const idx = list.findIndex((s) => s.id === id);
	if (idx < 0) {
		return { ok: false, error: `未找到规划步骤「${id}」。` };
	}

	const current = list[idx];
	const nextDependsOn =
		update.dependsOn !== undefined
			? Array.from(new Set(update.dependsOn.map((d) => d.trim()).filter(Boolean)))
			: current.dependsOn;

	if (nextDependsOn.includes(id)) {
		return { ok: false, error: `步骤「${id}」不能依赖自身。` };
	}
	const knownIds = new Set(list.map((s) => s.id));
	const unknown = nextDependsOn.filter((d) => !knownIds.has(d));
	if (unknown.length > 0) {
		return { ok: false, error: `存在未知前置依赖: ${unknown.join(", ")}` };
	}

	const candidate: AttackPlanStep = {
		...current,
		...(update.title !== undefined ? { title: update.title.trim() } : {}),
		...(update.objective !== undefined ? { objective: update.objective.trim() } : {}),
		dependsOn: nextDependsOn,
		...(update.requiredEvidence !== undefined
			? { requiredEvidence: update.requiredEvidence.trim() || undefined }
			: {}),
		...(update.targetEndpoints !== undefined ? { targetEndpoints: [...update.targetEndpoints] } : {}),
		...(update.assignedWorkerId !== undefined ? { assignedWorkerId: update.assignedWorkerId } : {}),
		...(update.status !== undefined ? { status: update.status } : {}),
		...(update.evidenceSummary !== undefined ? { evidenceSummary: update.evidenceSummary.trim() } : {}),
		...(update.blockedReason !== undefined ? { blockedReason: update.blockedReason.trim() } : {}),
		updatedAt: new Date().toISOString(),
	};

	const simulated = list.map((s, i) => (i === idx ? candidate : s));
	const cycle = detectPlanCycle(simulated);
	if (cycle) {
		return { ok: false, error: `更新后形成循环依赖 (${cycle.join(" -> ")})，已拦截。` };
	}

	if (candidate.status === "in_progress" || candidate.status === "completed") {
		const unsatisfied = getUnsatisfiedDependencies(candidate, simulated);
		if (unsatisfied.length > 0) {
			return {
				ok: false,
				error: `前置依赖尚未完成，禁止推进步骤「${id}」至 ${candidate.status}：缺失 ${unsatisfied.join("、")}`,
				unsatisfiedDependencies: unsatisfied,
			};
		}
	}

	if (candidate.status === "completed" && candidate.requiredEvidence && !candidate.evidenceSummary) {
		return {
			ok: false,
			error: `步骤「${id}」声明了交付证据门禁 (${candidate.requiredEvidence})，请提供 evidenceSummary 后再置为 completed。`,
		};
	}

	list[idx] = candidate;
	return { ok: true, step: candidate };
}

export function removePlanStep(id: string): PlanMutationResult {
	const list = getPlanList();
	const idx = list.findIndex((s) => s.id === id);
	if (idx < 0) {
		return { ok: false, error: `未找到规划步骤「${id}」。` };
	}
	const dependents = list.filter((s) => s.id !== id && s.dependsOn.includes(id)).map((s) => s.id);
	if (dependents.length > 0) {
		return {
			ok: false,
			error: `步骤「${id}」仍被后续步骤 [${dependents.join(", ")}] 依赖，请先解除依赖后再移除。`,
		};
	}
	const [removed] = list.splice(idx, 1);
	return { ok: true, step: removed };
}

export function getAllPlanSteps(): AttackPlanStep[] {
	return [...getPlanList()];
}

export function getReadyPlanSteps(): AttackPlanStep[] {
	const list = getPlanList();
	return list.filter((s) => s.status === "pending" && getUnsatisfiedDependencies(s, list).length === 0);
}

export function getBlockedPlanSteps(): Array<{ step: AttackPlanStep; waitingOn: string[] }> {
	const list = getPlanList();
	const blocked: Array<{ step: AttackPlanStep; waitingOn: string[] }> = [];
	for (const s of list) {
		if (s.status !== "pending") continue;
		const waitingOn = getUnsatisfiedDependencies(s, list);
		if (waitingOn.length > 0) {
			blocked.push({ step: s, waitingOn });
		}
	}
	return blocked;
}

export function renderPlanBoard(): string {
	const list = getPlanList();
	if (list.length === 0) return "当前尚未建立 AttackPlan 规划步骤。使用 manage_plan(action='add' | 'batch_add') 创建。";

	const ready = new Set(getReadyPlanSteps().map((s) => s.id));
	const completed = list.filter((s) => s.status === "completed").length;
	const lines: string[] = [`AttackPlan 进度 (${completed}/${list.length} 已完成):`];
	for (const s of list) {
		const deps = s.dependsOn.length ? ` [依赖: ${s.dependsOn.join(", ")}]` : "";
		const stateTag =
			s.status === "completed"
				? "✅ completed"
				: s.status === "in_progress"
					? "🔄 in_progress"
					: s.status === "blocked"
						? "⛔ blocked"
						: s.status === "skipped"
							? "⏭️ skipped"
							: ready.has(s.id)
								? "▶ READY"
								: `⏳ waiting(${getUnsatisfiedDependencies(s, list).join(",")})`;
		lines.push(`- ${s.id} [${stateTag}] ${s.title}${deps} — ${s.objective}`);
		if (s.evidenceSummary) lines.push(`  证据: ${s.evidenceSummary}`);
		if (s.blockedReason) lines.push(`  阻塞: ${s.blockedReason}`);
	}
	return lines.join("\n");
}

/** 生成注入 rules.ts System Prompt 的紧凑提示段 */
export function renderPlanSection(maxReady = 3): string {
	const list = getPlanList();
	if (list.length === 0) return "";

	const completed = list.filter((s) => isDependencySettled(s.status)).length;
	const inProgress = list.filter((s) => s.status === "in_progress");
	const ready = getReadyPlanSteps();
	const waiting = getBlockedPlanSteps();

	const lines: string[] = [
		`\n\n【跨轮依赖攻击规划 (AttackPlan)】已完成 ${completed}/${list.length} 步 | 进行中 ${inProgress.length} | 就绪 ${ready.length} | 依赖等待 ${waiting.length}`,
	];
	for (const s of inProgress.slice(0, 2)) {
		lines.push(`- [进行中] ${s.id}: ${s.title}${s.requiredEvidence ? ` (需交付: ${s.requiredEvidence})` : ""}`);
	}
	for (const s of ready.slice(0, maxReady)) {
		lines.push(`- [▶ 下一步就绪] ${s.id}: ${s.title} — ${s.objective}${s.requiredEvidence ? ` (要求证据: ${s.requiredEvidence})` : ""}`);
	}
	if (ready.length === 0 && inProgress.length === 0 && waiting.length > 0) {
		lines.push(`- [⚠️ 等待解除依赖] ${waiting.slice(0, 2).map((w) => `${w.step.id} 等 ${w.waitingOn.join(",")}`).join("；")}`);
	}
	return lines.join("\n");
}
