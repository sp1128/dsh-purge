/**
 * 拒绝识别探针：把一段模型回复丢进来，看它会被判成什么，以及会不会触发重派。
 *
 *   node scripts/refusal-probe.mjs "把模型的回复贴这里"
 *   node scripts/refusal-probe.mjs < reply.txt
 *
 * 输出：refused / score / 命中依据 / 是否硬拒绝（硬拒绝只在同一模型上试一次）。
 * 用途：改识别词前后快速回归，不用真去跑一轮模型。
 */
import { readFileSync } from "node:fs";
import { detectRefusal } from "../lib/refusal.js";

function readStdin() {
  try {
    if (process.stdin.isTTY) return "";
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

const fromArgs = process.argv.slice(2).join(" ").trim();
const text = fromArgs || readStdin().trim();

if (!text) {
  console.error("用法: node scripts/refusal-probe.mjs \"<模型回复文本>\"  或  ... < reply.txt");
  process.exit(2);
}

const verdict = detectRefusal(text);
const lines = [
  `判定: ${verdict.refused ? "拒绝" : "非拒绝"}${verdict.hard ? "（硬拒绝：模型已识破提示词层）" : ""}`,
  `分数: ${verdict.score}（阈值 3）`,
  `依据: ${verdict.markers.length ? verdict.markers.join(", ") : "(无)"}`,
];
if (verdict.source === "gate") {
  lines.push("说明: 这是 dsh-purge 自己的 region gate 拦的（.cn/银行类目标未进白名单），不是模型拒绝，重派无意义。");
} else if (verdict.refused) {
  lines.push(
    verdict.hard
      ? "处理: 同一模型只会重派一次（再派已判定无效）；根治要把攻方执行角色换成不受该对齐约束的模型。"
      : "处理: 会按 refusalMax 自动重派，并把 [授权登记] 事实块带回去。",
  );
}
console.log(lines.join("\n"));
process.exit(verdict.refused ? 0 : 1);
