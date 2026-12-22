# Start here: real shop data in your Supabase

You will load about 100,000 real, anonymised orders from Olist, a Brazilian online marketplace, and let Claude or
Cursor read them. Allow about 20 minutes. Commands are for the Terminal app on a Mac.

**Never paste a password or connection string into a chat.** You type them only in Terminal, where they stay hidden.

## 1. Make a new Supabase project

1. Go to https://supabase.com/dashboard and click **New project**. Do not reuse a project that has tables.
2. Name it `safe-mcp`. Click **Generate a password** and save it in your password manager.
   **If the project was already made for you:** open it, go to **Database > Settings**, click
   **Reset database password**, generate one there and save it.
3. When the project is ready, click **Connect** at the top and choose **Session pooler**. Copy the string.
4. In a private note, replace `[YOUR-DATABASE-PASSWORD]` in it, brackets included, with your password.
   This is your **admin connection string**.

The free plan allows 500 MB per project and 2 active projects. This data needs about 142 MB. A free project pauses
after a week without use; you can resume it from the dashboard.

## 2. Get the project running

Paste this into Terminal. It installs uv, which runs the project:

    curl -LsSf https://astral.sh/uv/install.sh | sh

Close Terminal and open it again, then paste these one at a time:

    git clone https://github.com/nithish25kumar/safe-mcp.git ~/safe-mcp
    cd ~/safe-mcp

If your Mac offers to install the command line developer tools, click **Install**, wait for it to finish, and run
the `git clone` line again.

## 3. Load the data

    caffeinate -i uv run python olist/load.py

Paste the admin connection string when asked. Nothing appears as you paste; press Enter. It ends with `Done`.
Uploading can take 20 minutes or more on a slow connection. If it stops partway, run it again: it continues where it
stopped. It changes nothing if the database already has other tables.

If the download fails, get the zip from https://www.kaggle.com/datasets/olistbr/brazilian-ecommerce and run
`uv run python olist/load.py ~/Downloads/archive.zip`, using the name of the file you downloaded.

## 4. Set up the safety layer

    uv run safe-mcp init --policy olist/policy.yaml

Paste the admin connection string again, then choose an **approver passphrase** of 12 or more characters.
Remember it: it is what lets you approve changes. Now delete the private note.

## 5. Open the approval page

    uv run safe-mcp approve --policy olist/policy.yaml

Leave this window open, go to http://127.0.0.1:8765 and sign in with your approver passphrase.

## 6. Connect Claude or Cursor

In a second Terminal window:

    cd ~/safe-mcp
    uv run safe-mcp client-config --policy olist/policy.yaml

Copy what it prints into the app's settings file, then restart the app:

- **Claude Desktop:** Settings > Developer > Edit Config
- **Cursor:** the file `~/.cursor/mcp.json`

If the file already lists other servers, add only the `"safe-mcp"` part inside its `"mcpServers"`.

## 7. Try it

- "How many orders are there for each status?"
- "Show me some 1-star reviews and translate them to English."
- "Find one shipped order and mark it as delivered." This one waits on the approval page. Reload the page, check
  the row, and approve or decline it. Then click **Activity** to see it, and **Undo** to put the old value back.

## About the data

[Brazilian E-Commerce Public Dataset by Olist](https://www.kaggle.com/datasets/olistbr/brazilian-ecommerce), licensed
[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). You may use it for learning and portfolio
projects if you credit Olist. You may not use it commercially, and if you share a changed copy it must carry the
same licence. The data is not included in this project; the script downloads it from Kaggle.
