"""Run with Python 3 to regenerate both standalone README illustrations."""
from pathlib import Path


def hero(question, reply, before, after, first, second):
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 320" role="img">
<title>{question} {reply}</title>
<defs>
  <linearGradient id="night" x2="1" y2=".55">
    <stop stop-color="#28233e"/><stop offset=".56" stop-color="#191c33"/><stop offset="1" stop-color="#103139"/>
  </linearGradient>
  <linearGradient id="peach" x2=".2" y2="1">
    <stop stop-color="#ffda88"/><stop offset="1" stop-color="#ff806d"/>
  </linearGradient>
  <linearGradient id="mint" x2="0" y2="1">
    <stop stop-color="#acffdc"/><stop offset="1" stop-color="#44cec4"/>
  </linearGradient>
  <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
    <circle cx="8" cy="8" r="1" fill="#cfdcff" opacity=".14"/>
  </pattern>
  <path id="star" d="M0-11Q1-1 9 0Q1 1 0 11Q-1 1-9 0Q-1-1 0-11"/>
  <g id="eyes" fill="#181932">
    <rect x="-14" y="-7" width="7" height="15" rx="3.5"/>
    <rect x="7" y="-7" width="7" height="15" rx="3.5"/>
  </g>
  <g id="typing" fill="#1d514e">
    <circle class="one" cx="-20" r="5"/><circle class="two" r="5"/><circle class="three" cx="20" r="5"/>
  </g>
</defs>
<style>
text {{font:600 31px -apple-system,BlinkMacSystemFont,"Segoe UI",Arial,"Hiragino Sans","Noto Sans CJK JP",sans-serif;text-anchor:middle;fill:#1a1d32}}
.name {{font-size:21px;letter-spacing:1px}}
.hidden {{opacity:0}}
@media (prefers-reduced-motion:no-preference) {{
  .ask,.answer,.thinking,.old,.new,.spark,.sun,.wave,.blink,.one,.two,.three {{
    animation:ask 9s cubic-bezier(.3,0,.15,1) -6s infinite
  }}
  .answer {{animation-name:answer}}
  .thinking {{animation-name:thinking}}
  .old {{animation-name:old}}
  .new {{animation-name:new}}
  .sun {{animation-name:sun}}
  .wave {{animation-name:wave}}
  .blink {{animation-name:blink}}
  .spark {{animation-name:spark}}
  .one,.two,.three {{animation-name:hop;animation-duration:.84s;animation-delay:0s}}
  .two {{animation-delay:.12s}}
  .three {{animation-delay:.24s}}
}}
@keyframes ask {{
  0%,94%,100% {{opacity:1;transform:translateY(0)}}
  97% {{opacity:.66;transform:translateY(3px)}}
}}
@keyframes answer {{
  0%,30%,96%,100% {{opacity:0;transform:translateY(7px)}}
  37%,91% {{opacity:1;transform:translateY(0)}}
}}
@keyframes thinking {{
  31%,93% {{opacity:0}}
  0%,27%,99%,100% {{opacity:1}}
}}
@keyframes old {{
  0%,49%,100% {{opacity:1;transform:translateY(0)}}
  53%,97% {{opacity:0;transform:translateY(-8px)}}
}}
@keyframes new {{
  0%,51%,97%,100% {{opacity:0;transform:translateY(9px)}}
  58%,92% {{opacity:1;transform:translateY(0)}}
}}
@keyframes spark {{
  0%,56%,81%,100% {{opacity:0;transform:scale(.3)}}
  63% {{opacity:1;transform:scale(1.2) rotate(18deg)}}
  72% {{opacity:1;transform:scale(.85)}}
}}
@keyframes sun {{
  0%,18%,63%,78%,100% {{transform:translateY(0)}}
  6% {{transform:translateY(-6px) rotate(-6deg)}}
  67% {{transform:translateY(4px) rotate(6deg)}}
}}
@keyframes wave {{
  0%,27%,48%,100% {{transform:translateY(0)}}
  35% {{transform:translateY(-7px) rotate(5deg)}}
}}
@keyframes blink {{
  0%,19%,22%,79%,82%,100% {{transform:scaleY(1)}}
  20%,80% {{transform:scaleY(.1)}}
}}
@keyframes hop {{0%,60%,100% {{transform:translateY(0)}} 30% {{transform:translateY(-7px)}}}}
</style>
<rect x="1" y="1" width="718" height="318" rx="25" fill="url(#night)" stroke="#526072"/>
<rect width="720" height="320" rx="25" fill="url(#dots)"/>
<g transform="translate(78 68)">
  <g class="sun">
    <path fill="url(#peach)" d="M-12-31Q0-55 12-31Q37-41 31-13Q55 0 31 13Q37 41 12 31Q0 55-12 31Q-37 41-31 13Q-55 0-31-13Q-37-41-12-31"/>
    <g transform="translate(6 1)"><use class="blink" href="#eyes"/></g>
  </g>
  <text class="name" y="71" style="fill:#ffcc98">{first}</text>
</g>
<g class="ask">
  <path fill="#fff0df" d="M168 29h369a26 26 0 0 1 26 26v25a26 26 0 0 1-26 26H168a26 26 0 0 1-26-26L129 68l13-12a26 26 0 0 1 26-27Z"/>
  <text x="352" y="79">{question}</text>
</g>
<g transform="translate(641 160)">
  <g class="wave">
    <path fill="url(#mint)" d="M-40 22v-23a40 40 0 0 1 80 0v23q0 23-20 10q-10-8-20 0t-20 0q-20 13-20-10"/>
    <use x="-6" y="-3" href="#eyes"/>
    <path d="M-40 0a40 40 0 0 1 80 0" fill="none" stroke="#f6fcff" stroke-width="5"/>
    <rect x="-47" y="-7" width="14" height="27" rx="7" fill="#f6fcff"/>
    <rect x="33" y="-7" width="14" height="27" rx="7" fill="#f6fcff"/>
  </g>
  <text class="name" y="69" style="fill:#93f6dc">{second}</text>
</g>
<path fill="#c0fae5" d="M551 124H209a26 26 0 0 0-26 26v25a26 26 0 0 0 26 26h342a26 26 0 0 0 26-26l13-12-13-12a26 26 0 0 0-26-27Z"/>
<g class="hidden thinking"><use x="380" y="163" href="#typing"/></g>
<g class="answer"><text x="380" y="174" style="font-size:29px">{reply}</text></g>
<g transform="translate(360 257)">
  <g class="hidden old">
    <rect x="-75" y="-29" width="150" height="58" rx="14" fill="#444862" stroke="#858ba5"/>
    <text y="11" style="fill:white">{before}</text>
  </g>
  <g class="new">
    <rect x="-114" y="-29" width="228" height="58" rx="14" fill="url(#mint)"/>
    <text y="11">{after}</text>
  </g>
  <g fill="#ffda88">
    <g transform="translate(-140 4)"><use class="spark" href="#star"/></g>
    <g transform="translate(141 -8)"><use class="spark" href="#star"/></g>
  </g>
</g>
</svg>
'''


for suffix, words in [
    ("", ("Does “Save” publish it?", "How about “Save draft”?", "Save", "Save draft", "AI 01", "AI 02")),
    (".ja", ("「保存」で公開される？", "「下書き保存」はどう？", "保存", "下書き保存", "AI 01", "AI 02")),
]:
    Path(__file__).with_name(f"readme-hero{suffix}.svg").write_text(hero(*words), encoding="utf-8")
