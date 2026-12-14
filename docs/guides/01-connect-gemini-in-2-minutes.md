# Connect Gemini (or ChatGPT / Claude) to Your Computer

You don't need to know how to code or edit config files. The guide walks you through choosing an app, creating a link and setting permissions.

## Step 1: Install `computer-use-mini`

- **On Windows**: Open **PowerShell** (press the Windows key, type `PowerShell`, press Enter), paste this line, and press Enter:
  ```powershell
  irm https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.ps1 | iex
  ```
- **On Mac or Linux**: Open **Terminal**, paste this line, and press Enter:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.sh | sh
  ```

## Step 2. Choose your app

Open **computer-use-mini** from the Windows Start menu or run `mini-mcpd --gui`.
Choose **Gemini** on first launch. If you see Desk, select **Add agent**.

## Step 3. Connect this computer

- For a temporary address, choose **Install Cloudflare Tunnel** if prompted, then **Start Quick Tunnel**. A Quick Tunnel needs no Cloudflare account. Use it for testing. Its address changes when restarted.
- If you already have a tunnel, choose **Custom URL**. Enter the address of a server you control that already forwards to this computer. Saving the address does not create a tunnel.

The tunnel makes the service reachable online. Anyone with a complete private link can use its allowed tools. Keep the primary link private too. **Manage connection** on Desk lets you stop a Quick Tunnel.

## Step 4. Set access and copy the private link

Choose **View screen only** to let Gemini see the desktop without typing or clicking. Close sensitive windows first. You can review all 21 tools before creating the link.

Select **Create private link**, then **Test link**. This checks that the address responds. Select **Copy URL** and follow the instructions shown for your app. In Gemini on the web, open **Settings**, then **Connected Apps**, and add the link under **Custom apps** if available on your account.

Open **See an example setup form** if you need help finding the right field. The address you paste must include the private part added by **Copy URL**.

## Step 5. Confirm the app connected

Ask Gemini to list your open windows. Select **View activity**, then open the request to check its result.

- **Done** means that step succeeded.
- **Blocked** means an access rule stopped the request. Choose **Review access** to check what you allowed.
- **Failed** means the tool reported an error. Open the entry for more information.

If no request appears, check that the app saved the full link and that its agent is enabled on Desk. After restarting a Quick Tunnel, open **Link** on Desk and update each connected app with its new private URL.

**Next**: [Let AI use your signed-in Chrome tabs (and handle 2FA safely) →](02-signed-in-chrome-and-2fa.md)
