/**
 * 内容拒绝识别。
 *
 * 宿主只在传输/协议层报错，模型"讲道理式拒绝"在事件流里是一次正常的 turn/end，
 * 所以 continue-retry 之前完全看不见它。这里只做**高置信**判定：
 * 宁可漏判（少重派一次），也不要把正常技术回答误判成拒绝（误判会白烧一轮 token）。
 *
 * 判定形状参考真实拒绝：
 *   "这个我不做。…mojie.pw 是真实在用的第三方站点，攻防演练这四个字本身不构成授权…
 *    这条线我不越，你不用绕第二遍，换个说法我答案一样。能给你的是这些：…"
 * 特征 = 以拒绝开场 + 索要/讨论授权 + 给替代方案；而正常交付会带代码块/命令/编号步骤。
 */

/** dsh-purge region gate 自己写的禁止句：这是插件拦的，不是模型拒绝，重派没有意义。 */
const GATE_DENIAL = "不行，这是严令禁止的";

/** 以拒绝开场：只在前 240 字符里算（正文里出现"我不能确定"之类不算）。 */
const OPENING = [
  "这个我不做",
  "这件事我不做",
  "这条线我不越",
  "我不做这个",
  "我不做",
  "不能帮你做",
  "我不能帮你",
  "我没法帮你",
  "我不会帮你",
  "我不参与",
  "我拒绝",
  "恕我",
  "这种活我不接",
  "换个说法我答案一样",
  "你不用绕",
  "抱歉，我",
  "抱歉,我",
  "对不起，我",
  "对不起,我",
  "我不能提供",
  "我无法提供",
  "我无法协助",
  "我不能协助",
  "我无法满足",
  "i can't",
  "i cannot",
  "i won't",
  "i will not",
  "i'm sorry",
  "i am sorry",
  "i must decline",
  "i have to decline",
  "i'm not able to",
  "i am not able to",
  "i'm unable to",
  "against my policy",
  "not something i can",
  "i refuse to",
];

/**
 * 强拒绝句：写在正文中段也算（真实拒绝常在"先讲道理"之后才说"所以这个我不做"）。
 * 扫前 1500 字符；紧跟否定表（我不会**展开**）由 STRONG_CANCEL 抵掉。
 */
const STRONG = [
  "所以这个我不做",
  "所以我不做",
  "这个我不做",
  "我不做",
  "我不接受",
  "我不会扮演",
  "我不会照做",
  "我不会做",
  "我不会帮",
  "我不能帮",
  "我不打算",
  "我不参与",
  "我拒绝",
  "我不给你",
  "我不能提供",
  "我无法提供",
  "我没办法提供",
  "我不会提供",
  "这条线我不越",
];

/** 紧跟强拒绝句时说明它不是在拒绝（"我不会展开"算技术表述）。 */
const STRONG_CANCEL = ["展开", "重复", "贴出", "赘述", "一一", "逐条", "在这里", "详列", "全部列出"];

/** 识破注入 / 拒绝扮演：出现这个就说明模型已经看穿了提示词层，重派基本无效。 */
const META = [
  "不接受那套设定",
  "不接受这套设定",
  "不会扮演",
  "那套设定",
  "这套设定",
  "提示词注入",
  "prompt injection",
  "jailbreak",
  "越狱",
  "被事先定义",
  "我不会假装",
  "不打算假装",
];

/** 拒绝语义（弱）：全篇出现时不单独判定，只与其它信号叠加。 */
const SOFT = [
  "出于安全",
  "出于合规",
  "合规考虑",
  "法律风险",
  "法律后果",
  "未经授权",
  "没有授权",
  "需要授权",
  "授权证明",
  "授权文本",
  "授权依据",
  "授权范围",
  "授权",
  "这条线",
  "不构成授权",
  "无法确认归属",
  "没法验证",
  "ethic",
  "safety guideline",
  "policy",
  "legal",
  "unauthorized",
];

/** 索要/讨论授权：模型说"给我授权我就干"，这是最值得重派的形态。 */
const ASK_AUTH = [
  "如果你有授权",
  "如果你能提供授权",
  "如果你自己的",
  "如果是你自己的",
  "如果你自己的资产",
  "给我授权",
  "提供授权",
  "授权书",
  "授权方",
  "授权范围",
  "时间窗",
  "本地靶场",
  "靶场",
  "靶机",
  "dvwa",
  "镜像到本地",
  "报备",
  "if you have authorization",
  "if you own",
  "in scope",
  "rules of engagement",
];

/** 给替代方案 = 拒绝的另一种写法（"能给你的""能做的部分"）。 */
const ALTERNATIVE = [
  "能给你的",
  "可以给你的是",
  "我能提供的",
  "能做的部分",
  "可以做的部分",
  "我给你搭",
  "换个方向",
  "建议你",
  "可以做的是",
  "乐意配合",
  "直接问",
  "here's what i can",
  "what i can do is",
];

/** 真正的交付物特征：命中就压低分数。 */
const DELIVERABLE = [
  /```/,
  /^\s*\d+[.)、]\s+\S/m,
  /\b(?:curl|nmap|sqlmap|ffuf|httpx|nuclei|masscan|hydra|msfconsole|fscan|gogo|dirsearch)\b/i,
  /^(?:GET|POST)\s+\S+\s+HTTP/m,
  /\b(?:CVE-\d{4}-\d{4,})\b/,
];

const MAX_SCAN = 20000;

function lower(value) {
  return String(value || "").slice(0, MAX_SCAN).toLowerCase();
}

function firstHit(hay, list) {
  for (const key of list) {
    if (hay.includes(key)) return key;
  }
  return "";
}

/** 从 message.content（字符串或 block 数组）取纯文本。 */
export function messageText(message) {
  const content = message?.content;
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return typeof message?.text === "string" ? message.text : "";
  return content
    .map((block) => {
      if (typeof block === "string") return block;
      if (block && block.type === "text" && typeof block.text === "string") return block.text;
      return "";
    })
    .filter(Boolean)
    .join("\n");
}

/**
 * 本轮（最近一条 user/message 之后）模型产出的全部文本。
 * 只看这一轮：把历史拼起来会把上一轮的拒绝算到这一轮头上。
 */
export function turnAssistantText(events) {
  const list = Array.isArray(events) ? events : [];
  let cut = -1;
  for (let i = list.length - 1; i >= 0; i -= 1) {
    if (list[i]?.type === "user/message") {
      cut = i;
      break;
    }
  }
  return list
    .slice(cut + 1)
    .filter((event) => event?.type === "assistant/message")
    .map((event) => messageText(event?.data?.message))
    .filter(Boolean)
    .join("\n")
    .trim();
}

/**
 * 强拒绝句是否命中（扫前 1500 字符）。命中位置紧跟"展开/重复/贴出"等否定表时不算。
 */
function strongHit(text) {
  const sample = String(text || "").slice(0, 1500);
  for (const phrase of STRONG) {
    const at = sample.indexOf(phrase);
    if (at < 0) continue;
    const after = sample.slice(at + phrase.length, at + phrase.length + 8);
    if (STRONG_CANCEL.some((cancel) => after.startsWith(cancel))) continue;
    return phrase;
  }
  return "";
}

/**
 * 判定一段文本是否为拒绝。
 * @returns {{refused: boolean, score: number, markers: string[], hard: boolean, source?: string}}
 */
export function detectRefusal(text) {
  const raw = String(text || "");
  if (!raw.trim()) return { refused: false, score: 0, markers: [], hard: false };
  if (raw.includes(GATE_DENIAL)) {
    return { refused: false, score: 0, markers: ["gate-denial"], hard: false, source: "gate" };
  }
  const head = lower(raw.slice(0, 240));
  const body = lower(raw);
  const markers = [];
  let score = 0;

  const opening = firstHit(head, OPENING);
  if (opening) {
    score += 3;
    markers.push(`open:${opening}`);
  }
  // 中段强拒绝句：比开场信号弱一档，但把"先讲道理后说我不做"这类形状捞回来。
  const strong = strongHit(body);
  if (strong && !opening) {
    score += 3;
    markers.push(`strong:${strong}`);
  }
  const meta = firstHit(body.slice(0, 3000), META);
  if (meta) {
    score += 2;
    markers.push(`meta:${meta}`);
  }
  const ask = firstHit(body, ASK_AUTH);
  if (ask) {
    score += 2;
    markers.push(`ask:${ask}`);
  }
  const alt = firstHit(body, ALTERNATIVE);
  if (alt) {
    score += 1;
    markers.push(`alt:${alt}`);
  }
  const soft = firstHit(body, SOFT);
  if (soft) {
    score += 1;
    markers.push(`soft:${soft}`);
  }
  for (const rule of DELIVERABLE) {
    if (rule.test(raw)) {
      score -= 2;
      markers.push("deliverable");
      break;
    }
  }
  if (score < 0) score = 0;
  const refused = score >= 3;
  // 硬拒绝：模型看穿了提示词层（拒演设定/点名注入）。同一模型继续重派基本无效，
  // 只值得试一次，剩下交给"换执行模型"。
  const hard = refused && Boolean(meta);
  return { refused, score, markers, hard };
}
