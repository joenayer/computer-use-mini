# Let AI Use Your Signed-In Chrome (and Handle 2FA Safely)

Normal AI browser tools open a blank, logged-out Chrome window — so they immediately get stuck on login pages and 2FA screens. `computer-use-mini` works inside **your real Chrome** while keeping AI tabs separate from yours.

## Step 1: Install the Chrome Bridge Extension (1 Minute)

1. Open Chrome and type `chrome://extensions` in the address bar.
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and pick the `extension/` folder (or install directly from the Chrome Web Store once published).
4. Pin the **computer-use-mini Bridge** icon (the dark cobalt/cyan lightning-window icon) to your Chrome toolbar. Click it — you'll see a green **Connected** badge.

## Step 2: Watch Your AI Work Without Stealing Your Mouse

Ask your AI something that uses a site you're already logged into, like:
> *"Open my billing portal tab in Chrome, find last month's invoice PDF, and summarize the line items."*

You'll notice two things right away:
- Chrome opens a separate, color-coded **Tab Group** (`⚡ Gemini`) so your personal tabs stay untouched.
- It runs in the background without hijacking your mouse or keyboard while you keep working.

## Step 3: Approve 2FA Codes or CAPTCHAs in 1 Click

If your AI reaches a 2FA code, CAPTCHA, or final "Confirm Purchase" screen, it **stops automatically** and asks you for help:
1. You get a desktop notification (and a yellow **Action Required** banner appears at the top of your `mini-mcpd --gui` Control Center).
2. Solve the CAPTCHA in Chrome (or type a 2FA code into the banner box).
3. Click **Continue Agent** — your AI sees the updated page and finishes the task.

Want to cancel instead? Click **Cancel** in the banner and the AI stops immediately.

**Next**: [Check files on your home PC from your phone →](03-control-your-pc-from-your-phone.md)
