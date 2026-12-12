# Run Rewrap for your team

This page takes a security or platform team from nothing to a running
server, findings with owners, and the first tickets in Jira or ServiceNow.
Plan on an afternoon. Each step says what you get from it, so you can stop
after any of them and still have something useful.

**You need:**

- A Linux or macOS machine with [Docker](https://docs.docker.com/get-docker/)
  (Docker Desktop, or Docker Engine with the Compose plugin). 2 CPUs, 4 GB of
  memory and 10 GB of disk are enough for thousands of servers.
- Administrator access to the machines you want scanned (for the agent).
- Optional: an export from your CMDB or asset spreadsheet (step 5), and a
  Jira Cloud or ServiceNow account that may create tickets (step 6).

## 1. Install the command

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh    # or: brew install miteshpant/tap/rewrap
rewrap version
```

The script checks that the release came from this project before installing
it ([Getting started](getting-started.md) has the details and other ways).

## 2. Start the server

```bash
rewrap up
```

This starts three containers: the Rewrap server, PostgreSQL and one agent.
It then scans a folder of sample files so you can see a result straight
away, and prints where to sign in. Everything lives in `~/.rewrap/stack`.
Run `rewrap up` again at any time: it keeps your data and secrets. To point
this first agent at a folder of your own instead of the samples, run
`rewrap up --scan /path/to/folder` (it only reads).

Open `http://127.0.0.1:8080` and sign in with the admin token, which this
prints:

```bash
sed -n 's/^REWRAP_ADMIN_TOKEN="\(.*\)"/\1/p' ~/.rewrap/stack/.env
```

**You get:** a working server with a first result, in about five minutes.

## 3. Follow the setup guide

On first sign-in a setup guide opens in the browser (later, it is under
**Get started** until you finish or skip it). It asks for your
organization's name and what to scan (folders, S3 buckets, websites,
databases). It then shows the commands for connecting an agent on your
platform, with your server's address filled in, and runs the first real scan.
The agent `rewrap up` started can run that scan too, but it only sees its
own folder (above); the places you list are for the agents you connect next.

**You get:** the score for what you chose, and the findings to fix first.

## 4. Connect agents where your data is

An agent is a small service that runs on a machine next to the data. It
reads files, buckets, websites or databases there, keeps any keys on that
machine, and sends back only what it found. The server never sees file
contents or keys.

**Let agents reach the server.** The server listens on 127.0.0.1 only. For
agents on other machines, put an HTTPS proxy in front of it on the same
machine, with a certificate your machines trust. With
[Caddy](https://caddyserver.com/docs/install), the whole configuration is:

```text
rewrap.example.com {
    tls /etc/ssl/rewrap.crt /etc/ssl/rewrap.key   # your company's certificate; leave this line out for a public name
    reverse_proxy 127.0.0.1:8080
}
```

Agents check the certificate against the machine's own trust store, so a
certificate from your internal CA works if that CA is installed there.

**Install and enroll.** On the **Agents** page, register an agent and copy
its token (the setup guide does the same). Then, on a Debian or Ubuntu
machine:

```bash
sudo apt install ./rewrap_<version>_amd64.deb      # from the release page
sudo rewrap-agent enroll --server https://rewrap.example.com --source /srv/data
sudo systemctl enable --now rewrap-agent
```

`enroll` asks for the token, so it never lands in your shell history. RHEL,
macOS and Windows work the same way: see
[Install an agent as a service](control-plane.md#install-an-agent-as-a-service).
On Linux the agent runs as its own `rewrap` user. Give it read access to each
source, for example `sudo setfacl -R -m u:rewrap:rX /srv/data`.

Start a scan with **New scan** on the Overview page: pick an agent that is
online and one of its places, then **Queue job**. Rescan regularly (weekly is a good
habit): each scan replaces the last one for that place, and rescans are what
move the trend lines and close tickets.

**You get:** one inventory of quantum-vulnerable cryptography across the
machines you connected.

## 5. Give every finding an owner

A finding nobody owns does not get fixed. Most organizations already record
which application each server or bucket belongs to, and who owns it, in a
CMDB. Export it (a ServiceNow configuration-item export, or any CSV with
columns such as *Application*, *Owner*, *Support group* and *Host name*),
then on the **Plan** page choose **Import owners**.

Rewrap matches every finding to its application through the host, bucket or
path it was found on, and shows what share of findings at risk now has an
owner. It also lists the places no application claims, so you know what to
add to the CMDB. Import again whenever the CMDB changes: the new import
replaces the old one. [Import owners from your CMDB](planning.md#import-owners-from-your-cmdb)
lists the columns it understands. Until your CMDB covers everything, the
next step can also open a ticket for each place no application claims.

**You get:** a plan in which each application has an owner, a team and a
priority order.

## 6. Send the work to your tracker

Rewrap opens **one ticket per application**, assigned through its owner and
team. When an application's findings change, it updates that ticket. When a
rescan shows the application is fixed, it closes the ticket. It never opens
duplicates.

1. **Credentials.** Add them to `~/.rewrap/stack/.env`, then run `rewrap up`
   again, which hands them to the server:

    ```bash
    # Jira Cloud: an Atlassian account and its API token
    # (id.atlassian.com → Security → API tokens)
    REWRAP_JIRA_EMAIL="rewrap-bot@example.com"
    REWRAP_JIRA_TOKEN="..."
    # or ServiceNow: an OAuth token, or a user and password
    REWRAP_SERVICENOW_USER="rewrap.integration"
    REWRAP_SERVICENOW_PASSWORD="..."
    ```

2. **Where tickets go.** Edit `~/.rewrap/stack/config/server.json`:

    ```json
    {
      "tickets": {
        "jira": { "url": "https://acme.atlassian.net", "project": "SEC" }
      }
    }
    ```

    For ServiceNow use
    `"servicenow": { "url": "https://acme.service-now.com", "default_group": "Security Operations" }`.
    Add `"unassigned": true` to the `tickets` section to also open one ticket
    for each place no application claims, so gaps in the CMDB reach someone.
    Then restart the server, which reads this file when it starts:

    ```bash
    docker compose --project-directory ~/.rewrap/stack restart server
    ```

3. **Preview, then sync.** The Plan page now has a **Tickets** panel.
   **Preview** lists what would be opened, updated or closed without
   changing anything. **Sync now** does it. At most 25 tickets are opened in
   one sync, so a mistake cannot flood a queue. Add `"auto_sync": "1h"` to
   the `tickets` section to keep tickets up to date by themselves.

**You get:** the work in the queues your teams already use, closed when the
fix is proven.

## 7. Let your team in, and show progress

**Single sign-on.** The admin token is for setting up. Give everyone else
their own account through your identity provider (Microsoft Entra ID, Okta,
Google or any OpenID Connect provider). Add an `sso` section to
`server.json` (the file [Team features](team-features.md#configuration-eejson)
calls `ee.json`),
put the client secret in `.env` as `REWRAP_OIDC_CLIENT_SECRET`, run
`rewrap up` again, and restart the server. Single sign-on needs the HTTPS
address from step 4. Roles come from your identity provider's groups:
viewers see results, operators run scans, admins change settings.

**Progress for leaders.** The **Trends** page shows findings at risk and the
share already fixed, by day, for the organization and each application, with
a CSV for slides. **Plan → Board report** is a one-page summary with
deadlines. US federal agencies can download the yearly
[federal inventory](federal-inventory.md) from the Plan page.

## Keep it running

- **Back up** `~/.rewrap/stack` (its `.env` and `config/` hold the secrets
  and the audit key) and the database:
  `docker compose --project-directory ~/.rewrap/stack exec postgres pg_dump -U rewrap rewrap > rewrap.sql`.
  To restore into a new installation, run `rewrap up --no-scan` with the
  saved `.env` and `config/` in place, then
  `docker compose --project-directory ~/.rewrap/stack exec -T postgres psql -U rewrap rewrap < rewrap.sql`.
- **Upgrade:** install the new release of the command, then `rewrap up`.
- **Logs:** `docker compose --project-directory ~/.rewrap/stack logs -f server`.
- **Stop:** `docker compose --project-directory ~/.rewrap/stack down`. Your
  data stays until you add `-v`.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `rewrap up` says Docker is not available | Start Docker Desktop, or install the Compose plugin (`docker compose version` must work). |
| Port 8080 is taken | `rewrap up --port 8090` |
| An agent never shows as connected | On that machine, `journalctl -u rewrap-agent` (Linux). Most often the address is wrong or the certificate is not trusted. |
| An agent can't read a folder | Give the `rewrap` user read access (`setfacl`, above), then scan again. |
| Owner coverage is low | The places without an owner are listed on the Plan page; add them to the CMDB, export and import again. |
| Ticket preview says the tracker refused (401 or 403) | Check the credentials in `.env`, run `rewrap up` again, then retry. Jira needs the account's email and an API token, not its password. |
| Ticket preview says it could not reach the tracker | Check the `url` in `server.json`. The server runs in a container: `localhost` there is the container itself, not this machine. |
| Ticket preview has nothing to change | No application with an owner has findings at risk yet. Import owners (step 5), or add `"unassigned": true`. |
| The server does not start after editing `server.json` | `docker compose --project-directory ~/.rewrap/stack logs server` names the line and column that are wrong. |
