const fs = require("fs");
const http = require("http");
const path = require("path");

// The instance writes into its own home and tmp folders at start (a preview gets folders of its own).
fs.writeFileSync(path.join(process.env.HOME, "started"), "1");
fs.writeFileSync(path.join(process.env.TMPDIR, "started"), "1");

// /probe tries the data folder two levels above HOME: for a preview (<app>/previews/<slug>/home) that is the
// production data folder <app>/data, which a preview must not read.
function probe() {
  try {
    fs.readdirSync(path.resolve(process.env.HOME, "../../../data"));
    return "readable";
  } catch (e) {
    return e.code || String(e);
  }
}

http
  .createServer((req, res) => res.end(req.url === "/probe" ? probe() : "git v1"))
  .listen(Number(process.env.PORT), process.env.HOST, () => console.log("listening"));
