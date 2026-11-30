module.exports = async function ({ window, document, $, $$, click, test, assert }) {
  const E = window.IpEngine;

  await test("page loads with a prefilled list and no results", async () => {
    assert.ok($("#ips").value.includes("8.8.8.8"));
    assert.ok($("#out").textContent.includes("Nothing checked yet"));
  });

  await test("checking renders a card per valid address", async () => {
    click($("#run"));
    const cards = $$("#out .ip");
    assert.strictEqual(cards.length, 6, "six valid IPs");
    assert.ok($("#out .errline"), "one invalid line reported");
  });

  await test("known scanner is malicious with high score", async () => {
    const card = $$("#out .ip").find(c => c.textContent.includes("45.155.205.233"));
    assert.ok(card.className.includes("malicious"));
    assert.ok(card.textContent.includes("score 85"));
  });

  await test("private address is not-applicable", async () => {
    const card = $$("#out .ip").find(c => c.textContent.includes("192.168.1.10"));
    assert.ok(card.className.includes("not-applicable"));
    assert.ok(card.textContent.includes("RFC1918"));
  });

  await test("documentation range is labelled as such, not private", async () => {
    const card = $$("#out .ip").find(c => c.textContent.includes("203.0.113.9"));
    assert.ok(card.textContent.includes("documentation range"));
    assert.ok(!card.textContent.includes("RFC1918"), "must not claim RFC1918");
  });

  await test("IPv6 documentation range works", async () => {
    const card = $$("#out .ip").find(c => c.textContent.includes("2001:db8::1"));
    assert.ok(card.textContent.includes("documentation range (IPv6)"));
    assert.ok(card.textContent.includes("IPv6"));
  });

  await test("CGNAT is identified", async () => {
    const card = $$("#out .ip").find(c => c.textContent.includes("100.64.0.5"));
    assert.ok(card.textContent.includes("CGNAT"));
  });

  await test("invalid input is reported, not crashed on", async () => {
    assert.ok($("#out .errline").textContent.includes("not a valid IPv4 or IPv6 address"));
  });

  await test("sample threat intel raises scores and is labelled", async () => {
    $("#sample").checked = true;
    window.__ipTest.run();
    const card = $$("#out .ip").find(c => c.textContent.includes("45.155.205.233"));
    assert.ok(card.textContent.includes("sample-intel"));
    assert.ok(card.textContent.includes("100"), "confidence shown");
    assert.ok(card.textContent.includes("score 100"));
  });

  await test("sample intel marks 8.8.8.8 as clean", async () => {
    const card = $$("#out .ip").find(c => c.textContent.includes("8.8.8.8"));
    assert.ok(card.className.includes("clean"));
  });

  await test("results are sorted by score, worst first", async () => {
    const scores = $$("#out .ip").map(c => parseInt(c.textContent.match(/score (\d+)/)[1], 10));
    assert.deepStrictEqual(scores, scores.slice().sort((a, b) => b - a));
  });

  await test("clear empties the list and the results", async () => {
    click($("#clear"));
    assert.strictEqual($("#ips").value, "");
    assert.ok($("#out").textContent.includes("Nothing checked yet"));
  });

  await test("an empty submission says nothing to check", async () => {
    click($("#run"));
    assert.ok($("#out").textContent.includes("Nothing to check"));
  });

  await test("a malicious address is escaped, never injected", async () => {
    $("#ips").value = '<img src=x onerror=alert(1)>';
    window.__ipTest.run();
    assert.strictEqual(document.querySelectorAll("#out img").length, 0);
    assert.ok($("#out .errline").textContent.includes("<img"), "shown as text");
  });

  await test("engine matches the Python reference on all golden IPs", async () => {
    const fs = require("fs");
    const cases = JSON.parse(fs.readFileSync(process.env.PARITY_FILE, "utf8"));
    for (const c of cases) {
      if (!c.valid) {
        let threw = false;
        try { E.classifyOffline(c.ip); } catch (e) { threw = true; }
        assert.ok(threw, "should reject " + JSON.stringify(c.ip));
        continue;
      }
      const off = E.classifyOffline(c.ip);
      const v = E.verdictFrom(off);
      assert.strictEqual(off.scope, c.offline.scope, "scope for " + c.ip);
      assert.strictEqual(JSON.stringify(off.flags), JSON.stringify(c.offline.flags), "flags for " + c.ip);
      assert.strictEqual(JSON.stringify(off.reasons), JSON.stringify(c.offline.reasons), "reasons for " + c.ip);
      assert.strictEqual(v.verdict, c.verdict, "verdict for " + c.ip);
      assert.strictEqual(v.score, c.score, "score for " + c.ip);
    }
  });
};
