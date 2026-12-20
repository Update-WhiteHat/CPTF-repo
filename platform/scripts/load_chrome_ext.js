// load_chrome_ext.js — Chrome 137+ 外置扩展注入器（CDP Extensions.loadUnpacked）
// 用法: node load_chrome_ext.js <扩展目录1> <扩展目录2> ...
// 前置: chrome 以 --remote-debugging-port=9222 --enable-unsafe-extension-debugging 启动
// 依赖: Node 22+ 内置 WebSocket（无第三方依赖）
const http = require("http");
const extPaths = process.argv.slice(2);

const getJson = (url) => new Promise((resolve, reject) => {
  http.get(url, (res) => {
    let data = "";
    res.on("data", (chunk) => { data += chunk; });
    res.on("end", () => { try { resolve(JSON.parse(data)); } catch (e) { reject(e); } });
  }).on("error", reject);
});

(async () => {
  if (!extPaths.length) { console.error("no extension paths"); process.exit(2); }
  const version = await getJson("http://127.0.0.1:9222/json/version");
  const ws = new WebSocket(version.webSocketDebuggerUrl);
  let seq = 0;
  const pending = new Map();
  ws.addEventListener("message", (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  });
  const send = (method, params) => new Promise((resolve, reject) => {
    seq += 1;
    const id = seq;
    pending.set(id, resolve);
    ws.send(JSON.stringify({id, method, params: params || {}}));
    setTimeout(() => { if (pending.has(id)) { pending.delete(id); reject(new Error("timeout: " + method)); } }, 20000);
  });
  await new Promise((resolve) => ws.addEventListener("open", resolve));
  for (const path of extPaths) {
    try {
      const result = await send("Extensions.loadUnpacked", {path});
      console.log("[ext-ok]", path, JSON.stringify(result.result || {}));
    } catch (error) {
      console.error("[ext-fail]", path, String(error.message || error));
    }
  }
  process.exit(0);
})().catch((error) => { console.error("[fatal]", error.message || error); process.exit(1); });
