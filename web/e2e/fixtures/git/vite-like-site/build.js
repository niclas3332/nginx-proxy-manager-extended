// Writes dist/index.html with the commit the build ran for (npme sets NPME_GIT_SHA).
const fs = require("fs");
fs.mkdirSync("dist", { recursive: true });
fs.writeFileSync("dist/index.html", `<!doctype html>\n<title>vite-like-site</title>\n<p>sha ${process.env.NPME_GIT_SHA || "missing"}</p>\n`);
console.log("built", process.env.NPME_GIT_SHA);
