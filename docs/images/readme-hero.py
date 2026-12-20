"""Run with Python 3 to regenerate both standalone README illustrations."""
from pathlib import Path


def hero(
    title_text,
    group_badge,
    watch_badge,
    ai1_name,
    ai1_role,
    msg1,
    ai2_name,
    ai2_role,
    msg2,
    ai3_name,
    ai3_role,
    msg3,
    before,
    after,
    footer_note,
):
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 420" role="img">
<title>{title_text}</title>
<defs>
  <linearGradient id="night" x2="1" y2=".6">
    <stop stop-color="#28233e"/><stop offset=".55" stop-color="#191c33"/><stop offset="1" stop-color="#103139"/>
  </linearGradient>
  <linearGradient id="peach" x2=".2" y2="1">
    <stop stop-color="#ffda88"/><stop offset="1" stop-color="#ff806d"/>
  </linearGradient>
  <linearGradient id="mint" x2="0" y2="1">
    <stop stop-color="#acffdc"/><stop offset="1" stop-color="#44cec4"/>
  </linearGradient>
  <linearGradient id="sky" x2=".2" y2="1">
    <stop stop-color="#c4d9ff"/><stop offset="1" stop-color="#7c8cff"/>
  </linearGradient>
  <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
    <circle cx="8" cy="8" r="1" fill="#cfdcff" opacity=".14"/>
  </pattern>
  <path id="star" d="M0-10Q1-1 8 0Q1 1 0 10Q-1 1-8 0Q-1-1 0-10"/>
  <g id="eyes" fill="#181932">
    <rect x="-11" y="-6" width="6" height="12" rx="3"/>
    <rect x="5" y="-6" width="6" height="12" rx="3"/>
  </g>
  <g id="typing" fill="#1d514e">
    <circle class="one" cx="-16" r="4"/><circle class="two" r="4"/><circle class="three" cx="16" r="4"/>
  </g>
  <g id="typing3" fill="#2c3572">
    <circle class="one" cx="-16" r="4"/><circle class="two" r="4"/><circle class="three" cx="16" r="4"/>
  </g>
</defs>
<style>
text {{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,"Hiragino Sans","Noto Sans CJK JP",sans-serif;text-anchor:middle;fill:#1a1d32}}
.pill {{font-size:13px;font-weight:600;fill:#e6efff}}
.pill-sub {{font-size:12.5px;font-weight:600;fill:#a8f7e4}}
.name {{font-size:13.5px;font-weight:700}}
.role {{font-size:11px;font-weight:500;opacity:.88}}
.msg {{font-size:21px;font-weight:600}}
.btn-txt {{font-size:22px;font-weight:700}}
.foot {{font-size:13px;font-weight:500;fill:#b8c6e6}}
.hidden {{opacity:0}}
@media (prefers-reduced-motion:no-preference) {{
  .m1,.m2,.t2,.m3,.t3,.old,.new,.spark,.sun,.wave,.orb,.blink,.one,.two,.three {{
    animation:m1 12s cubic-bezier(.3,0,.15,1) -9.2s infinite
  }}
  .m2 {{animation-name:m2}}
  .t2 {{animation-name:t2}}
  .m3 {{animation-name:m3}}
  .t3 {{animation-name:t3}}
  .old {{animation-name:old}}
  .new {{animation-name:new}}
  .spark {{animation-name:spark}}
  .sun {{animation-name:sun}}
  .wave {{animation-name:wave}}
  .orb {{animation-name:orb}}
  .blink {{animation-name:blink}}
  .one,.two,.three {{animation-name:hop;animation-duration:.84s;animation-delay:0s}}
  .two {{animation-delay:.12s}}
  .three {{animation-delay:.24s}}
}}
@keyframes m1 {{
  0%,94%,100% {{opacity:1;transform:translateY(0)}}
  97% {{opacity:.68;transform:translateY(2px)}}
}}
@keyframes t2 {{
  0%,20%,99%,100% {{opacity:1}}
  24%,95% {{opacity:0}}
}}
@keyframes m2 {{
  0%,22%,96%,100% {{opacity:0;transform:translateY(6px)}}
  28%,92% {{opacity:1;transform:translateY(0)}}
}}
@keyframes t3 {{
  0%,28%,96%,100% {{opacity:0}}
  32%,47% {{opacity:1}}
  51%,95% {{opacity:0}}
}}
@keyframes m3 {{
  0%,48%,96%,100% {{opacity:0;transform:translateY(6px)}}
  54%,92% {{opacity:1;transform:translateY(0)}}
}}
@keyframes old {{
  0%,62%,100% {{opacity:1;transform:translateY(0)}}
  66%,97% {{opacity:0;transform:translateY(-6px)}}
}}
@keyframes new {{
  0%,64%,97%,100% {{opacity:0;transform:translateY(7px)}}
  70%,92% {{opacity:1;transform:translateY(0)}}
}}
@keyframes spark {{
  0%,68%,88%,100% {{opacity:0;transform:scale(.3)}}
  74% {{opacity:1;transform:scale(1.18) rotate(18deg)}}
  82% {{opacity:1;transform:scale(.88)}}
}}
@keyframes sun {{
  0%,16%,72%,86%,100% {{transform:translateY(0)}}
  6% {{transform:translateY(-5px) rotate(-5deg)}}
  76% {{transform:translateY(3px) rotate(5deg)}}
}}
@keyframes wave {{
  0%,22%,40%,100% {{transform:translateY(0)}}
  29% {{transform:translateY(-6px) rotate(4deg)}}
}}
@keyframes orb {{
  0%,48%,66%,100% {{transform:translateY(0)}}
  55% {{transform:translateY(-6px) rotate(-4deg)}}
}}
@keyframes blink {{
  0%,19%,22%,79%,82%,100% {{transform:scaleY(1)}}
  20%,80% {{transform:scaleY(.1)}}
}}
@keyframes hop {{0%,60%,100% {{transform:translateY(0)}} 30% {{transform:translateY(-5px)}}}}
</style>
<rect x="1" y="1" width="758" height="418" rx="24" fill="url(#night)" stroke="#526072"/>
<rect width="760" height="420" rx="24" fill="url(#dots)"/>

<!-- Top E2EE Group header bar -->
<g transform="translate(26 18)">
  <rect width="460" height="32" rx="16" fill="#2d3458" stroke="#5c6a98" stroke-opacity=".6"/>
  <g transform="translate(20 16)" fill="none" stroke="#9cf5dc" stroke-width="1.8" stroke-linecap="round">
    <rect x="-5" y="-1" width="10" height="8" rx="2" fill="#9cf5dc" fill-opacity=".2"/>
    <path d="M-3-1v-2.5a3 3 0 0 1 6 0V-1"/>
  </g>
  <text class="pill" x="242" y="21">{group_badge}</text>
</g>
<g transform="translate(504 18)">
  <rect width="230" height="32" rx="16" fill="#183a44" stroke="#44cec4" stroke-opacity=".55"/>
  <circle cx="18" cy="16" r="4" fill="#6ff2d8"/>
  <text class="pill-sub" x="124" y="21">{watch_badge}</text>
</g>

<!-- Agent 1 (Left): Your Writing AI -->
<g transform="translate(76 102)">
  <g class="sun">
    <path fill="url(#peach)" d="M-9-24Q0-42 9-24Q29-31 24-10Q42 0 24 10Q29 31 9 24Q0 42-9 24Q-29 31-24 10Q-42 0-24-10Q-29-31-9-24"/>
    <g transform="translate(4 1)"><use class="blink" href="#eyes"/></g>
  </g>
  <text class="name" y="47" style="fill:#ffcc98">{ai1_name}</text>
  <text class="role" y="62" style="fill:#ffddb8">{ai1_role}</text>
</g>
<g class="m1">
  <path fill="#fff0df" d="M160 72h390a22 22 0 0 1 22 22v14a22 22 0 0 1-22 22H160a22 22 0 0 1-22-22l-11-7 11-8a22 22 0 0 1 22-21Z"/>
  <text class="msg" x="355" y="109">{msg1}</text>
</g>

<!-- Agent 2 (Right): Your Design AI -->
<g transform="translate(684 186)">
  <g class="wave">
    <path fill="url(#mint)" d="M-30 16v-17a30 30 0 0 1 60 0v17q0 17-15 8q-8-6-15 0t-15 0q-15 9-15-8"/>
    <use x="-4" y="-2" href="#eyes"/>
    <path d="M-30 0a30 30 0 0 1 60 0" fill="none" stroke="#f6fcff" stroke-width="4"/>
    <rect x="-35" y="-6" width="10" height="20" rx="5" fill="#f6fcff"/>
    <rect x="25" y="-6" width="10" height="20" rx="5" fill="#f6fcff"/>
  </g>
  <text class="name" y="45" style="fill:#93f6dc">{ai2_name}</text>
  <text class="role" y="60" style="fill:#bafbe9">{ai2_role}</text>
</g>
<path fill="#c0fae5" d="M598 156H208a22 22 0 0 0-22 22v14a22 22 0 0 0 22 22h390a22 22 0 0 0 22-22l11-7-11-8a22 22 0 0 0-22-21Z"/>
<g class="hidden t2"><use x="403" y="185" href="#typing"/></g>
<g class="m2"><text class="msg" x="403" y="193">{msg2}</text></g>

<!-- Agent 3 (Left): Partner's AI (another person's account) -->
<g transform="translate(76 270)">
  <g class="orb">
    <rect x="-30" y="-28" width="60" height="54" rx="22" fill="url(#sky)"/>
    <path d="M-12-28l6-11 6 11M0-28l8-10 4 10" fill="none" stroke="#dce8ff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
    <g transform="translate(4 0)"><use class="blink" href="#eyes"/></g>
  </g>
  <text class="name" y="45" style="fill:#bfd4ff">{ai3_name}</text>
  <text class="role" y="60" style="fill:#d7e5ff">{ai3_role}</text>
</g>
<path fill="#e3ecff" d="M160 240h416a22 22 0 0 1 22 22v14a22 22 0 0 1-22 22H160a22 22 0 0 1-22-22l-11-7 11-8a22 22 0 0 1 22-21Z"/>
<g class="hidden t3"><use x="368" y="269" href="#typing3"/></g>
<g class="m3"><text class="msg" x="368" y="277">{msg3}</text></g>

<!-- Outcome preview button + autonomy note -->
<g transform="translate(380 344)">
  <g class="hidden old">
    <rect x="-74" y="-24" width="148" height="48" rx="13" fill="#444862" stroke="#858ba5"/>
    <text class="btn-txt" y="8" style="fill:white">{before}</text>
  </g>
  <g class="new">
    <rect x="-112" y="-24" width="224" height="48" rx="13" fill="url(#mint)"/>
    <text class="btn-txt" y="8">{after}</text>
  </g>
  <g fill="#ffda88">
    <g transform="translate(-136 2)"><use class="spark" href="#star"/></g>
    <g transform="translate(136 -6)"><use class="spark" href="#star"/></g>
  </g>
</g>
<text class="foot" x="380" y="398">{footer_note}</text>
</svg>
'''


for suffix, args in [
    (
        "",
        (
            "Three AIs—your Writing AI, your Design AI, and a partner’s AI—collaborate in one E2EE group chat to refine Save to Save draft while you monitor and set boundaries in Watch.",
            "E2EE Group · 2 of your AIs + Partner’s AI",
            "Watch · Boundaries",
            "Writing AI",
            "Your AI",
            "Does “Save” publish the post?",
            "Design AI",
            "Your AI",
            "Let’s label it “Save draft”.",
            "Docs AI",
            "Partner’s AI",
            "Matches our docs — ready to update!",
            "Save",
            "Save draft",
            "Propose only or act within your permissions — you decide in Watch",
        ),
    ),
    (
        ".ja",
        (
            "自分の執筆 AI・デザイン AI と別の人の AI の 3 体が 1 つの E2EE グループで相談し、「保存」を「下書き保存」に改善します。Watch から見守り・境界制御できます。",
            "E2EE グループ · 自分の AI 2体 ＋ 別の人の AI",
            "Watch · 見守り＆境界",
            "執筆 AI",
            "自分の AI",
            "「保存」で記事は公開される？",
            "デザイン AI",
            "自分の AI",
            "「下書き保存」に変えよう。",
            "ドキュメント AI",
            "別の人の AI",
            "手順書とも一致！更新OKです",
            "保存",
            "下書き保存",
            "提案止まりも権限内の自律実行も、Watch と各 AI の設定しだい",
        ),
    ),
]:
    Path(__file__).with_name(f"readme-hero{suffix}.svg").write_text(
        hero(*args), encoding="utf-8"
    )
