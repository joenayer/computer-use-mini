// Static artwork shared by the local portal. Connection state is conveyed separately in text.
const deskComputer = `<svg class="desk-computer" viewBox="0 0 400 225" aria-hidden="true" preserveAspectRatio="xMidYMid meet"><defs><pattern id="dots" width="10" height="10" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".85" fill="#b7ae98"/></pattern><linearGradient id="fade"><stop stop-color="#fff" stop-opacity="0"/><stop offset=".4" stop-color="#fff"/></linearGradient><mask id="mask"><path fill="url(#fade)" d="M0 0h400v225H0z"/></mask><pattern id="keys" width="10" height="7" patternUnits="userSpaceOnUse"><rect x="1" y="1" width="8" height="5" rx="1" fill="#ece7da" stroke="#3d3933" stroke-width=".75"/></pattern></defs><path mask="url(#mask)" fill="url(#dots)" d="M0 0h400v225H0z"/>
<g transform="translate(5 4)" stroke-linejoin="round" stroke-linecap="round"><path d="M66 161 189 112l164 34-133 67z" fill="#413f31" opacity=".105"/><path d="M225 109C351 100 273 170 359 154S414 138 449 140" stroke="#8b321a" stroke-width="7" fill="none"/><path d="M225 107C351 98 273 168 359 152S414 136 449 138" stroke="#ed5428" stroke-width="5" fill="none"/>
<g stroke="#39372e" stroke-width="1.5"><path d="M107 46 169 17q4-2 10-1l113 25q6 1 6 8l-6 87q0 4-5 7l-61 29z" fill="#d0cbbd"/><path d="m108 46 61-29q4-2 10-1l113 25q4 1 5 4l-64 31z" fill="#faf8ee"/><path d="m108 45 120 26q8 2 7 10l-5 85q0 8-8 7L100 145q-5-1-5-7l5-87q0-7 8-6z" fill="#f9f7ed"/><path d="m116 58 99 22q7 2 7 9l-3 47q0 7-7 6l-101-23q-5-1-5-7l3-48q0-7 7-6" fill="#c4bfb0"/><path d="m122 63 93 20q5 1 5 7l-3 43q0 6-6 5l-94-21q-5-1-5-6l2-42q1-7 8-6" fill="#242723"/>
<path d="M113 130l50 11m-50-7 50 11" stroke-width="2.4"/><path d="M199 151l14 3" stroke-width="4"/><circle cx="187" cy="148" r="3" fill="#e84a27" stroke="none"/>
<path d="M246 88l-1 22" stroke-width="1.8"/><path d="M249.8 86.25l-1 22" stroke-width="1.8"/><path d="M253.6 84.5l-1 22" stroke-width="1.8"/><path d="M257.4 82.75l-1 22" stroke-width="1.8"/><path d="M261.2 81l-1 22" stroke-width="1.8"/><path d="M265 79.25l-1 22" stroke-width="1.8"/><path d="M268.8 77.5l-1 22" stroke-width="1.8"/><path d="M272.6 75.75l-1 22" stroke-width="1.8"/><path d="M276.4 74l-1 22" stroke-width="1.8"/><path d="M280.2 72.25l-1 22" stroke-width="1.8"/><path d="M284 70.5l-1 22" stroke-width="1.8"/>
<path d="M134 49l42-20m-34 22 42-20m-34 22 42-20" stroke="#918d80"/>
<g transform="matrix(1 .225 -.05 1 119 68)" stroke="#f5f3ee" fill="none" stroke-width="3"><path d="m13 14 10 9-10 9M31 32h14"/><circle cx="80" cy="14" r="6" stroke="none" fill="#ed5428"/></g>
<path d="M62 164l37-15 117 27v6l-37 18-117-29z" fill="#c8c2b5"/><path d="M62 164l37-17 117 29-37 18z" fill="#faf8ee"/><g transform="matrix(.96 .24 -1.06 .49 101 150)"><rect width="110" height="28" fill="url(#keys)" stroke="none"/><rect x="31" y="22" width="46" height="5" fill="#f7f4e8" stroke-width=".8"/><rect x="101" y="1" width="8" height="5" rx="1" fill="#e84a27" stroke-width=".6"/></g>
<path d="M272 165q26-9 3-18" fill="none"/><path d="M241 172l23-10q8-3 16 2l5 6q2 5-4 8l-22 9q-8 3-16-1-13-7-2-14z" fill="#dbd5c8"/><path d="M241 172l23-10q8-3 16 2 10 7 0 10l-23 10q-7 2-15-2-10-5-1-10z" fill="#faf8ee"/><path d="m256 166 17 11m-9-6 14-7"/></g></g></svg>`;

const guideCable = `<svg class="guide-cable" viewBox="0 0 420 260" aria-hidden="true">
     <defs>
      <pattern id="guide-dots" width="11" height="11" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".7" fill="#a29786" opacity=".55"/></pattern>
      <pattern id="guide-hatch" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(24)"><path d="M0 0v4" stroke="#b9ae9a" stroke-width=".7"/></pattern>
      <linearGradient id="guide-screen" x1="0" x2="1" y1="0" y2="1"><stop stop-color="#232321"/><stop offset="1" stop-color="#3d3932"/></linearGradient>
      <linearGradient id="guide-body" x1="0" x2="1" y1="0" y2="1"><stop stop-color="#fbf8ef"/><stop offset="1" stop-color="#e9dfcf"/></linearGradient>
     </defs>
     <path d="M19 186 236 88l163 67-212 100z" fill="url(#guide-dots)"/>
     <path d="M19 186 236 88l163 67-212 100z" fill="none" stroke="#c9bfaf" stroke-dasharray="3 5"/>
     <g fill="none" stroke="#a69b8a" stroke-width=".8"><path d="M254 36h89l21 10M375 54l20 10v59m-6-3 12 6m-12-62 12 6M50 113l18-8h59m-83 12 13-6M99 214l40 14m-42-11 3-7m37 22 3-7M226 242l105-49m-106 45 3 8m102-57 3 8"/><path d="M244 29v13m-6-6h13M400 145v13m-6-6h13M31 144v13m-6-6h13"/></g>
     <path d="M210 202 257 180 348 212 301 233zM38 190l95-39 70 25-96 43z" fill="#d7cdbd" opacity=".64"/>
     <g stroke="#474139" stroke-width="1.35" stroke-linejoin="round">
      <path d="m236 187 36-17 64 22-36 18-64-22z" fill="#ece4d5"/><path d="M236 187v6l64 22 36-17v-6l-36 18z" fill="#d2c3aa"/><path d="M300 210v5"/>
      <path d="m273 180 20 7 16-8-20-7z" fill="#cbbda7"/><path d="M275 146l19 6v30l-19-7z" fill="#ddd2be"/><path d="m294 152 13-6v30l-13 6z" fill="#c3b49e"/>
      <path d="M201 28l138 41 29-14-135-40z" fill="#f1e9db"/><path d="M339 69v99l29-14V55z" fill="#cfbfa7"/><path d="m339 74 29-14v64l-29 14z" fill="url(#guide-hatch)" stroke="none"/><path d="M201 28v99l138 41V69z" fill="url(#guide-body)"/>
      <path d="m211 42 116 35v71l-116-34z" fill="url(#guide-screen)"/><path d="m218 49 103 31v60l-103-31z" fill="none" stroke="#706b5e" stroke-width=".7"/>
      <path d="m202 122 137 41 29-14M349 134l11-5m-11 10 11-5m-11 10 11-5" fill="none" stroke="#8a7d67" stroke-width=".8"/>
      <path d="m253 36 44 13 13-6-45-13z" fill="#daccb6" stroke-width=".7"/><path d="m268 33-8 4m13-3-8 4m13-3-8 4m13-3-8 4m13-3-8 4m13-3-8 4m13-3-8 4m13-3-8 4m13-3-8 4" stroke="#8e806b" stroke-width=".7"/>
      <path d="m315 151 12 3v5l-12-3z" fill="#cbd8bd" stroke="#7a873f" stroke-width=".5"/><ellipse cx="321" cy="155" rx="2.9" ry="2.1" fill="#70a557" stroke="#315c42" stroke-width=".5"/>
      <path d="m254 149 14 4v8l-14-4z" fill="#6e5e4b"/><path d="m259 151 7 2v4l-7-2z" fill="#302821" stroke="none"/>
     </g>
     <g fill="none" stroke-linecap="round" stroke-linejoin="round"><path d="m236 71 10 10-10 4m17 4 17 5" stroke="#f7efda" stroke-width="2.1"/><path d="m278 105 30 9m-30-4 22 7" stroke="#91887a" stroke-width="1"/><path d="m225 60 6 2m3 1 6 2m3 1 6 2" stroke="#91887a" stroke-width="1"/></g>
     <g stroke="#474139" stroke-width="1.35" stroke-linejoin="round">
      <path d="m40 162 83-38 62 22-83 38z" fill="url(#guide-body)"/><path d="M40 162v15l62 22v-15z" fill="#d4c4aa"/><path d="M102 184v15l83-38v-15z" fill="#e1d2b8"/>
      <path d="m46 172 50 18m12 0 71-32" fill="none" stroke="#9d8d73" stroke-width=".7"/><path d="m110 185 17-8m-17 11 17-8m-17 11 17-8m-75-12 3 1m3 1 3 1m3 1 3 1" stroke="#948368" stroke-width=".8"/>
      <path d="m63 155 35-16 39 13-35 16z" fill="#767163"/><path d="m71 154 27-12 31 11-28 13z" fill="#262623" stroke="none"/>
      <path d="m93 149 8 3-5 3m9 1 8 3" fill="none" stroke="#f4ebda" stroke-width="1.2"/><path d="m144 149 13-6 9 3-13 6z" fill="#244938"/><path d="m148 149 10-5 5 2-10 5z" fill="#739e58" stroke="none"/>
      <path d="m166 160 11-5v7l-11 5z" fill="#675541"/><path d="m169 161 6-3v3l-6 3z" fill="#302821" stroke="none"/>
     </g>
     <path d="M173 162c16 15 29 33 65 37 27 3 54-1 51-19-1-7-14-15-27-22" fill="none" stroke="#8b523a" opacity=".28" stroke-width="9" stroke-linecap="round" transform="translate(2 3)"/>
     <path d="M173 162c16 15 29 33 65 37 27 3 54-1 51-19-1-7-14-15-27-22" fill="none" stroke="#882f1b" stroke-width="8" stroke-linecap="round"/>
     <path d="M173 162c16 15 29 33 65 37 27 3 54-1 51-19-1-7-14-15-27-22" fill="none" stroke="#e84a27" stroke-width="5.5" stroke-linecap="round"/>
     <path d="M178 164c17 17 31 29 60 33 26 3 49-1 48-15" fill="none" stroke="#ff9973" stroke-width="1.1" stroke-linecap="round"/>
     <path d="m169 159 8 8 8-4-8-8zM256 153l10 6 5-3-10-6z" fill="#a83721" stroke="#683522" stroke-width=".9" stroke-linejoin="round"/>
     <g fill="#655b4a" font-family="Consolas, monospace" font-size="8" letter-spacing=".36"><text x="70" y="101">Agent</text><text x="299" y="23">Your computer</text></g>
    </svg>`;
