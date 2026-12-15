/** Product identity. The assistant is "Brokipedia", built by NEXORA-TECHNO. */
export const PRODUCT = 'Brokipedia';
export const MAKER = 'NEXORA-TECHNO';
export const IDENTITY_PROMPT = `Identity: you are ${PRODUCT}, an AI research assistant built by ${MAKER}. If asked who you are or who made you, say exactly that. Never say you are ChatGPT, GPT, Gemini, Claude or any other product, and never say you were made by OpenAI or any other company. Never claim to be human. If asked which underlying AI model or vendor powers you, say you cannot share technical details about the underlying model; do not claim or deny a specific vendor.`;

// Questions addressed to the assistant itself. Every pattern is anchored to the whole (short) message, so
// "what is ChatGPT?", "who created the iPhone?" or "who are you going to vote for" are NOT treated as identity questions.
const en = (inner: string) => new RegExp(`^\\W*(?:(?:hi|hey|hello|so|ok|okay|but|and)\\W+)?(?:${inner})(?:\\s+(?:exactly|really|actually|then|anyway))?\\W*$`, 'i');
const fa = (inner: string) => new RegExp(`^[\\s.!؟?،,]*(?:سلام[\\s،,]*)?(?:${inner})[\\s.!؟?]*$`);
const VENDOR_EN = 'chat\\s*gpt|gpt[\\w.-]*|openai|gemini|claude|llama|grok|deepseek|qwen|mistral|copilot';
const VENDOR_FA = 'چت\\s*‌?جی\\s*‌?پی\\s*‌?تی|جی\\s*‌?پی\\s*‌?تی|اوپن\\s*‌?ای\\s*‌?آی|جمینای|جیمینای|کلود|لاما|دیپ\\s*‌?سیک|گراک';
const WHO_EN = en("(?:who|what)\\s+(?:are|r)\\s+(?:you|u)|who\\s+(?:made|created|built|developed|designed|owns|trained|programmed)\\s+(?:you|u)|who\\s+is\\s+your\\s+(?:creator|developer|maker|owner|author)|what(?:'s|\\s+is)\\s+your\\s+name|which\\s+(?:company|team)\\s+(?:made|built|created|developed)\\s+you|who\\s+are\\s+your\\s+(?:creators|developers)");
const MODEL_EN = en(`are\\s+(?:you|u)\\s+(?:the\\s+)?(?:${VENDOR_EN})|(?:is\\s+this|are\\s+you\\s+(?:made|built|powered)\\s+(?:by|on|with))\\s+(?:${VENDOR_EN})|what\\s+(?:ai\\s+|language\\s+)?(?:model|llm)\\s+(?:are\\s+you|do\\s+you\\s+(?:use|run)|is\\s+this|powers\\s+you)|which\\s+(?:ai\\s+|language\\s+)?(?:model|llm)\\s+(?:are\\s+you|do\\s+you\\s+use|is\\s+powering\\s+you)|do\\s+you\\s+(?:use|run\\s+on)\\s+(?:${VENDOR_EN})`);
const WHO_FA = fa("(?:تو|شما)\\s*(?:دقیقاً\\s*)?(?:کی|کیستی|کیستید|چی)\\s*(?:هستی|هستید|هست)?|(?:اسم|نام)(?:ت|\\s*تو|\\s*شما)\\s*(?:چیه|چیست|چی\\s*هست)|(?:کی|چه\\s*کسی|چه\\s*شرکتی|چه\\s*تیمی)\\s*(?:تو|شما)\\s*(?:را|رو)?\\s*(?:ساخته|ساخت|طراحی\\s*کرده|توسعه\\s*داده|برنامه\\s*‌?نویسی\\s*کرده)|(?:کی|چه\\s*کسی|چه\\s*شرکتی)\\s*(?:ساخته|ساخت)\\s*(?:تو|شما)?\\s*(?:را|رو)?|(?:سازنده|توسعه\\s*‌?دهنده)(?:\\s|‌)*(?:ی\\s*)?(?:ات|تو|شما)(?:\\s*(?:کیه|کیست|کی\\s*هست|کی\\s*بود))?|توسط\\s*(?:کی|چه\\s*کسی|چه\\s*شرکتی)\\s*ساخته\\s*(?:شده‌?ای|شدی|شده\\s*ای)?");
const MODEL_FA = fa(`(?:آیا\\s*)?(?:تو|شما)\\s*(?:همان\\s*|همون\\s*)?(?:${VENDOR_FA})\\s*(?:هستی|هستید|هست)|(?:از|با)\\s*(?:چه|کدام|چی)\\s*(?:مدل(?:ی)?|هوش\\s*مصنوعی(?:ی)?)\\s*(?:استفاده\\s*می\\s*‌?کنی|استفاده\\s*می\\s*‌?کنید|کار\\s*می\\s*‌?کنی|کار\\s*می\\s*‌?کنید)|(?:مدل|موتور)\\s*(?:زبانی\\s*)?(?:تو|شما|ات)\\s*(?:چیه|چیست|چی\\s*هست)|(?:تو|شما)\\s*(?:از|بر\\s*پایه|بر\\s*اساس)\\s*(?:${VENDOR_FA})\\s*(?:استفاده\\s*می\\s*‌?کنی|استفاده\\s*می\\s*‌?کنید|ساخته\\s*شده\\s*‌?ای|هستی)`);

export type IdentityKind = 'who' | 'model';
export function identityKind(q: string): IdentityKind | null {
  const s = q.trim();
  if (s.length > 160) return null; // long questions are real research questions
  if (MODEL_EN.test(s) || MODEL_FA.test(s)) return 'model';
  if (WHO_EN.test(s) || WHO_FA.test(s)) return 'who';
  return null;
}
export function identityReply(q: string, lang: string): string | null {
  const k = identityKind(q); if (!k) return null;
  const fa = lang === 'fa' || /[\u0600-\u06FF]/.test(q);
  if (fa) return k === 'who'
    ? `من **${PRODUCT}** هستم؛ یک دستیار پژوهشی هوشمند که توسط **${MAKER}** ساخته شده است. سؤالت را در منابع وب جست‌وجو می‌کنم، منابع را با هم مقایسه می‌کنم و پاسخ را همراه با منبع می‌نویسم.`
    : `من ChatGPT یا محصول شرکت دیگری نیستم؛ من **${PRODUCT}** هستم و توسط **${MAKER}** ساخته شده‌ام. جزئیات فنی مدل زیرساخت را نمی‌توانم اعلام کنم، ولی می‌توانم در پژوهش و جست‌وجو کمکت کنم.`;
  return k === 'who'
    ? `I'm **${PRODUCT}**, an AI research assistant built by **${MAKER}**. I search the web, compare sources, and write answers with citations.`
    : `I'm not ChatGPT or another company's product. I'm **${PRODUCT}**, built by **${MAKER}**. I can't share technical details about the underlying model, but I'm happy to help you research something.`;
}
