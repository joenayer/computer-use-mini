# Let AI Use Your Signed-In Chrome (and Handle 2FA Safely)

Normal AI browser tools open a blank, logged-out Chrome window — so they immediately get stuck on login pages and 2FA screens. `computer-use-mini` works inside **your real Chrome** while keeping AI tabs separate from yours.

## Step 1: Install the Chrome Bridge Extension (1 Minute)

1. Open Chrome and type `chrome://extensions` in the address bar.
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and pick the `extension/` folder (or install directly from the Chrome Web Store once published).
4. Pin the **computer-use-mini Bridge** icon (the matte-carbon keycap icon with the rust-vermilion status dot) to your Chrome toolbar. Click it — you'll see a green **Connected** badge.

## Step 2: Watch Your AI Work — and Take Control Anytime

Ask your AI something that uses a site you're already logged into, like:
> *"Open my billing portal tab in Chrome, find last month's invoice PDF, and summarize the line items."*

You'll notice three things right away:
- Chrome places AI tabs in their own color-coded **Tab Group** so your personal tabs stay untouched.
- A compact floating **Control Pill** appears at the bottom-center of any active AI tab (`<Agent> · Working…`).
- **Take control anytime**: Click **Take control** right on the pill to pause the agent cleanly (the border turns calm green: **You're in control**). Sign in, type a password, or fix a form across as many SSO redirects as needed — then click **Done** to hand control back.
- **Toolbar popup control**: Click the **computer-use-mini** icon in your Chrome toolbar anytime to see all **Controlled Tabs** and hit **Take control**, **Done**, **Focus**, or **Detach** from one list.
- **Instant disconnect**: Click **×** on the pill, click **Detach** in the toolbar popup, or drag the tab out of the agent's Tab Group to detach the agent immediately.

## Step 3: Approve 2FA Codes or CAPTCHAs Right Inside the Tab

If your AI reaches a 2FA code, CAPTCHA, or final "Confirm Purchase" screen, it **stops automatically** and asks you for help:
1. The floating Control Pill turns rust-vermilion (**`<Agent> needs your help`**) right inside the active Chrome tab (and also mirrors in your `mini-mcpd --gui` Control Center with a desktop notification).
2. Complete the sign-in or CAPTCHA in Chrome (or type an optional 2FA note in the pill's input box).
3. Click **Done** — your AI captures a fresh snapshot of the updated page and finishes the task.

Want to cancel instead? Click **Cancel** in the pill (or in `/ui`) and the AI stops immediately.

**Next**: [Check files on your home PC from your phone →](03-control-your-pc-from-your-phone.md)
