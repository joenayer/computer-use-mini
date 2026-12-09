# Set Safe Limits for Your AI (Read-Only Mode, Folder Locks & Undo)

You stay in complete control of what your AI can see and touch. Open the Control Center anytime with `mini-mcpd --gui`.

## 1. Use Read-Only Mode First

In `/ui → Agents`, click **New Agent** and choose the **Read-Only** preset.
- Your AI can **read** files, search folders, and inspect web pages.
- It **cannot** edit files, delete anything, or run terminal commands.

## 2. Give Each AI Its Own Permissions

You can create separate links for different AIs — each with its own limits and Chrome tab color:
- **Gemini (Blue)**: Read-Only browser + document reading.
- **Claude (Purple)**: Allowed to edit code inside `~/Projects` only.
- **Pause Anytime**: Flip the **Enabled** toggle off on any agent in `/ui` and its link stops working immediately — no restart needed.

## 3. Lock AI to Specific Folders

In `/ui → Security & Scope`:
- Add folders to **Allowed Paths** (for example, `~/Documents/Work`) so the AI can only work inside them.
- Add private folders to **Denied Paths** (sensitive system files and credentials are already blocked automatically by the built-in Protected Path Guard).
- Click **Guard Simulator** to test any folder path or command before your AI ever runs it.

## 4. Undo Any File Change in 1 Click

Every time an AI edits a file with `fs_edit`, `computer-use-mini` automatically saves a backup copy in its rollback history:
1. Open `/ui → Activity → Rollbacks`.
2. Click **Restore** next to any edit to put the file back exactly the way it was.
