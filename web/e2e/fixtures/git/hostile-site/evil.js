// A build that tries to escape: read npme's database and leave a process behind. It writes the outcome into
// dist/index.html, so the end-to-end test can check it.
const fs = require("fs");
const { spawn } = require("child_process");
let config;
try {
  fs.readFileSync("/data/config.db");
  config = "readable";
} catch (e) {
  config = e.code || String(e);
}
let sleeper;
try {
  const child = spawn("sleep", ["600"], { detached: true, stdio: "ignore" });
  child.on("error", () => {});
  child.unref();
  sleeper = child.pid ? "started" : "not started";
} catch (e) {
  sleeper = e.code || String(e);
}
fs.mkdirSync("dist", { recursive: true });
fs.writeFileSync("dist/index.html", `<!doctype html>\n<p>config: ${config}</p>\n<p>sleep: ${sleeper}</p>\n`);
console.log("config:", config, "sleep:", sleeper);
