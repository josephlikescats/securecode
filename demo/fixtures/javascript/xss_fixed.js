// DEMO SOURCE ONLY: scan this file; do not run it.
app.get("/preview", (req, res) => {
  const content = req.query.html;
  document.getElementById("preview").textContent = content;
});
