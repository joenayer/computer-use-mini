# Launch Video Script & Multi-Clip Production Planner

A complete 60-second flagship launch video plan (plus 3 short-form social cutdowns) designed for **Google Flow / Veo** clip generation + **FFmpeg** stitching, adhering to `docs/BRAND.md`.

## 1. Flagship 60-Second Launch Video ("1 URL. Full Computer Use.")

**Target Format**: `16:9` (`1920×1080`, 60fps, dark obsidian `#0B1120` theme) + `9:16` vertical cutdown for Shorts/Reels/TikTok.
**Pacing**: Fast, crisp, visual-first — prove the value in the first **4 seconds**.

| Scene | Time | Visual / On-Screen Action | Voiceover Script | On-Screen Caption |
| :--- | :---: | :--- | :--- | :--- |
| **1. Hook (The Pain)** | `0:00–0:08` | Split screen: Left shows Gemini/ChatGPT saying *"I can't access your computer"*; right shows a Playwright headless window stuck on a 2FA login wall + RAM meter spiking to `1.2 GB`. | *"Your cloud AI can't touch your computer — and local browser MCPs burn a gigabyte of RAM just to get stuck on a login screen."* | **Cloud AI has no hands. Local MCPs hit login walls.** |
| **2. Brand Reveal** | `0:08–0:15` | Brand teaser clip (`icon.png` squircle glows Electric Cobalt `#2563EB` → Cyan `#22D3EE`, glides left as `/ui` Control Center and Chrome tab group fan out). | *"Meet `computer-use-mini`: one 7.8 megabyte safe Rust binary that gives any AI agent full Computer Use and your real signed-in Chrome — via one single HTTPS URL."* | **computer-use-mini · 7.8 MB Rust · 11 MB RAM** |
| **3. 1-URL Magic** | `0:15–0:28` | Screen recording: run `mini-mcpd --init --preset gemini-safe --client gemini` → click **Start Quick Tunnel** in `/ui` → paste **1 URL** into Gemini Custom MCP. Zero OAuth screens. | *"Run `mini-mcpd --init`, click Start Quick Tunnel, and paste one link into Gemini, ChatGPT, Claude, or Cursor. No Docker. No Node. No four-step OAuth dance."* | **1 Link. Zero OAuth. Works in Gemini & Claude.** |
| **4. Signed-In Chrome + 2FA Handoff** | `0:28–0:44` | Screen recording: Agent opens a glowing cyan Chrome Tab Group (`⚡ Gemini`), checks signed-in GitHub PRs, hits a 2FA screen → pauses cleanly → OS notification + `/ui` **Action Required** banner pops up → user clicks **Continue Agent** → task completes without ever stealing mouse focus. | *"It works inside your real signed-in Chrome in its own color-coded tab group — never stealing your focus. Hit 2FA or a CAPTCHA? It pauses, notifies you in `/ui`, and resumes the second you click Continue."* | **Signed-In Chrome + 1-Click 2FA Handoff** |
| **5. Speed, Tokens & CTA** | `0:44–0:60` | Animated comparison bars (Obsidian + Cyan): **6.2x faster snapshots** (`5.21 ms`, `1.58 ms` diffs), **59%–72% fewer LLM tokens** (`64k` vs `157k–234k`), **94% smaller schema**. End card with `computer-use-mini` logo, GitHub URL, and install one-liner. | *"6.2x faster browser snapshots. Up to 72% fewer tokens on the exact same tasks. Open-source, dual-licensed MIT and Apache 2.0, and zero `unsafe` Rust. Install it in ten seconds."* | **6.2x Faster · 72% Fewer Tokens · Star on GitHub** |

---

## 2. Google Flow / Veo B-Roll Generation Prompts (Consistent Brand Style)

Pass `docs/assets/icon.png` as the visual reference for all clips so lighting and color stay unified:

1. **Clip A (Intro Reveal — 8s)**:
   > Sleek dark-mode software reveal starting from the obsidian, electric cobalt (#2563EB), and cyan (#22D3EE) app icon in the reference image. The squircle pulses with a cyan light sweep, glides left as a dark browser window and terminal card fan out smoothly to the right with glowing cobalt connection lines. 60fps Apple/Linear keynote motion graphics, #0B1120 canvas.
2. **Clip B (1-URL Tunnel Bridge — 6s)**:
   > Minimalist 3D isometric dark-mode tech visual on #0B1120 obsidian background: a glowing cyan HTTPS link beam travels cleanly from a floating cloud AI orb through a sleek glass security shield directly into a sleek compact workstation desktop, lighting up a chrome browser tab group in electric cobalt #2563EB. Crisp studio lighting, zero text artifacts.
3. **Clip C (Speed & Token Bars — 6s)**:
   > Clean editorial dark-mode data visualization animation on #0B1120 obsidian: glowing cyan (#22D3EE) sleek progress bar shoots across 6x faster than two muted slate competitor bars below it, while a minimalist token counter ticks down smoothly. High-craft Linear/Vercel aesthetic, subtle gridlines, crisp contrast.
4. **Clip D (Outro Logo Lockup — 5s)**:
   > Smooth dark-mode outro animation: the obsidian and electric cobalt squircle app icon from the reference image centers gracefully on a #0B1120 canvas with a soft cyan radial glow pulsing subtly behind it, ready for clean typography overlay.

---

## 3. Stitching Multiple Clips + Voiceover with FFmpeg

Once you export your Veo/Flow B-roll clips (`clip_a.mp4`, `clip_b.mp4`, `clip_c.mp4`, `clip_d.mp4`) and real screen recordings (`demo_init.mp4`, `demo_2fa.mp4`):

```bash
# 1. Normalize all clips to 1920x1080 60fps H.264
for f in clip_a demo_init demo_2fa clip_c clip_d; do
  ffmpeg -y -i "${f}.mp4" -vf "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=#0B1120,fps=60" -c:v libx264 -pix_fmt yuv420p -an "norm_${f}.mp4"
done

# 2. Concatenate into master silent cut
printf "file 'norm_%s.mp4'\n" clip_a demo_init demo_2fa clip_c clip_d > concat.txt
ffmpeg -y -f concat -safe 0 -i concat.txt -c copy master_video.mp4

# 3. Mux voiceover + subtle background bed (-18 dB)
ffmpeg -y -i master_video.mp4 -i voiceover.wav -c:v copy -c:a aac -b:a 192k -shortest launch_video_master.mp4
```

## 4. Short-Form Cutdowns (Social Distribution)

- **X / Twitter (25s loop)**: Scene 2 (brand reveal) → Scene 3 (paste 1 URL into Gemini) → Scene 4 (signed-in Chrome + 2FA handoff) → Speed/Token bar card.
- **YouTube Shorts / Reels (30s `9:16`)**: Hook ("Stop burning 230k tokens on Playwright MCP") → live side-by-side speed/token bar → 1-URL Gemini demo → install one-liner.
- **Reddit `r/mcp` & `r/LocalLLaMA` (20s GIF/MP4)**: Pure screen recording of `mini-mcpd --init` + `browser_act(action="ask_user")` pausing for 2FA in `/ui` and resuming cleanly (zero marketing fluff — devs love raw proof).
