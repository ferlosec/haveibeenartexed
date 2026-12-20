# ruff: noqa: E501  (stylesheet rules, kept one per line as in CSS)
"""The web page's stylesheet, served at /app.css: the terminal window from the design.

Kept in Python so the package is Python only.
"""

CSS = r""":root {
  color-scheme: dark;
  --outside: #0b0c10;
  --window: #12151c;
  --bar: #151922;
  --line: #262b36;
  --text: #e6e9f0;
  --soft: #8b949e;
  --red: #e5484d;
  --orange: #f76b15;
  --amber: #f5a524;
  --green: #46a758;
  --grey: #6b7280;
  --ink: #111318;
  --mono: "JetBrains Mono", ui-monospace, "Cascadia Code", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; padding: 40px 20px; background: var(--outside); color: var(--text); font: 15px/1.6 var(--mono); }
a { color: var(--text); text-decoration-color: var(--soft); }
.window { max-width: 1180px; margin: 0 auto; background: var(--window); border: 1px solid var(--line); border-radius: 14px; overflow: hidden; }
.bar { display: flex; align-items: center; gap: 8px; padding: 12px 18px; background: var(--bar); border-bottom: 1px solid var(--line); color: var(--soft); font-size: 13px; }
.bar i { width: 12px; height: 12px; border-radius: 50%; background: #3a3f4b; }
.bar span { margin-left: 14px; }
.screen { padding: 28px 30px 24px; }

header { margin-bottom: 26px; }
.kicker { margin: 0 0 6px; color: var(--soft); font-weight: 700; letter-spacing: .1em; }
.art { margin: 0; font: 15px/1.05 var(--mono); overflow-x: auto; }
.art .red { color: var(--red); }
.art .white { color: #f4f4f5; }
.name { display: none; margin: 0; font: 800 44px/1 var(--mono); color: var(--red); }
.name span { color: #f4f4f5; }
@media (max-width: 760px) { .art { display: none; } .name { display: block; } }
.what { margin: 18px 0 0; font-weight: 700; }
.soft { color: var(--soft); }
.ok { color: var(--green); }

form label { display: block; margin-bottom: 8px; }
.prompt { color: var(--soft); }
textarea { width: 100%; padding: 12px 14px; resize: vertical; background: #0e1117; color: var(--text); border: 1px solid var(--line); border-radius: 6px; font: 14px/1.5 var(--mono); }
.actions { display: flex; flex-wrap: wrap; align-items: center; gap: 14px; margin-top: 10px; }
.actions p { margin: 0; font-size: 13px; }
button { padding: 8px 18px; border: 0; border-radius: 4px; background: var(--red); color: var(--ink); font: 700 14px/1.2 var(--mono); cursor: pointer; }
button:hover { filter: brightness(1.1); }
:focus-visible { outline: 2px solid var(--text); outline-offset: 2px; }

#results { margin-top: 26px; display: grid; gap: 30px; }
.result { border-top: 1px solid var(--line); padding-top: 22px; }
.head { margin: 0 0 6px; display: flex; flex-wrap: wrap; align-items: center; gap: 6px 22px; }
.band { display: inline-block; padding: 1px 12px; font-weight: 700; color: var(--ink); white-space: nowrap; }
.v-artexed, .v-artex-operator { background: var(--red); }
.v-probably-artexed, .v-likely-artex { background: var(--orange); }
.v-artex-knocked, .v-possible-artex { background: var(--amber); }
.v-not-artexed { background: var(--green); }
.v-no-artex-signal { background: var(--grey); color: #fff; }
.summary { margin: 8px 0 0; max-width: 90ch; }

.rows { display: grid; grid-template-columns: 110px 1fr; gap: 14px 18px; margin: 18px 0 0; }
.rows dt { font-weight: 700; }
.rows dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
@media (max-width: 640px) { .rows { grid-template-columns: 1fr; gap: 2px; } .rows dd { margin-bottom: 10px; } }
table { border-collapse: collapse; }
td { padding: 1px 24px 1px 0; vertical-align: top; }
.signals .short { display: block; }
.signals .detail { display: block; color: var(--soft); font-size: 13px; }
.w-strong { color: var(--red); }
.w-medium { color: var(--amber); }
.w-weak, .w-context { color: var(--soft); }
.w-benign { color: var(--green); }
.tag { color: var(--amber); }
ol { margin: 0; padding-left: 22px; }

.guide { margin-top: 30px; border-top: 1px solid var(--line); padding-top: 16px; }
.guide summary { cursor: pointer; width: fit-content; }
.guide h3 { margin: 18px 0 10px; font-size: 15px; }
.guide .band { width: 210px; }
.guide td { padding-bottom: 6px; }
.note { margin: 30px 0 0; color: var(--soft); font-size: 13px; }
"""
