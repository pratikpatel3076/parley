# Deploying Parley

Parley runs as one free web service on [Render](https://render.com), with its
data in a free [Neon](https://neon.com) PostgreSQL database.

**It is an unaudited demo.** Tell anyone you invite not to use it for anything
that matters.

## Why the database is separate

Render's free plan wipes the service's disk whenever it restarts, redeploys or
sleeps, and it can restart at any time. A SQLite file there would lose every
account and message. A wake-up ping prevents the sleep, not the other two.

## 1. Create the database

1. Sign up at Neon and create a project in **AWS Asia Pacific (Singapore)**, next
   to the server. To host somewhere else, pick that region here and set the same
   place as `region` in `render.yaml` before the first deploy.
2. Open **Connect**, turn **Connection pooling** off, and copy the connection
   string. It starts with `postgresql://`.

Treat that string as a password. Paste it only into Render.

The server refuses to start with the pooled address (the one containing
`-pooler`), because the pooler breaks its prepared statements.

## 2. Create the web service

1. In Render choose **New > Blueprint** and connect this repository.
2. Paste the Neon string when asked for `DATABASE_URL`, then apply.

Render builds the `Dockerfile`, creates `SECRET_KEY` itself, and gives the
service an `https://….onrender.com` address. The server accepts sign-ins from
that address automatically. For a custom domain, set `ALLOWED_ORIGINS`, for
example `["https://chat.example.com"]`.

After that, every commit on `main` that passes CI is deployed.

## 3. Keep it awake

A free service sleeps after 15 minutes without a visit and takes about a minute
to wake. In an uptime monitor such as [UptimeRobot](https://uptimerobot.com),
add an HTTP check:

- **Address:** `https://<your service>.onrender.com/health`
- **Every:** 10 minutes

Use `/health`, not a page that reads data. It never touches the database, so
Neon can still sleep and save its free hours.

Limits to know about:

- Render gives a workspace 750 free hours a month. One service that never sleeps
  uses up to 744, so there is no room for a second one.
- Neon's free plan gives 100 compute-hours a month, about 400 hours of use at its
  smallest size. An open, visible Parley tab polls every 5 seconds and counts as
  use the whole time.
- We found nothing in Render's documentation (December 2026) for or against
  wake-up pings. If they stop working, the service sleeps and wakes again;
  nothing is lost.

## 4. Put it on a phone

**Add the icon before creating an account.** On an iPhone, the home-screen app
and Safari keep separate storage, so an account made in Safari cannot be opened
from the icon.

- **iPhone:** open the address in Safari, then **Share > Add to Home Screen**.
- **Android:** open it in Chrome, then **menu > Add to Home screen**.

This is still the web app. It has no notifications, receives messages only while
it is open, and asks for the password again whenever the phone closes it.

An account lives on the device that created it. Clearing the browser's data or
deleting the iPhone icon loses the account for good.

## 5. Check it

```bash
curl -i https://<your service>.onrender.com/health
```

Expect `200`, `{"status":"ok","app":"Parley"}` and a `content-security-policy`
header. Then create two accounts in separate browsers, send a message each way,
restart the service from Render's dashboard, and sign in again. The messages
should still be there.

Signing in takes a few seconds on the free plan, because password checks are
slow on purpose and the plan has a small share of a processor.

## Moving later

Neither Render nor Neon can change the region of something that already exists.
Moving means creating a new service and a new database, and copying the data.

**Keep the same web address when you move.** Each account's private key is stored
by the browser for that one address. If the address changes, nobody can open
their account at the new one, even with all the data copied. A custom domain
avoids this, because it can point at the new service.

## Starting over

Parley cannot upgrade a database that an older version made. When a new version
needs different tables, the server refuses to start and its log says "This
database was made by an older version of Parley". Render keeps the previous
version running until a new one starts.

**This deletes every account and message for good.** Do it only while they are
all test accounts.

1. In Neon, open **SQL Editor** and run:

   ```sql
   DROP TABLE messages, sessions, users;
   ```

2. In Render, choose **Manual Deploy > Deploy latest commit**. The server creates
   the new tables.
3. In each browser that had an account, clear the site's data. Otherwise it still
   holds the old keys: it refuses to register the same username again, and warns
   that your contacts' keys changed.

On your own computer, stop the server and delete `backend/parley.db` instead.

## Running the image anywhere else

```bash
docker build -t parley .
docker run -p 10000:10000 -e SECRET_KEY=… -e DATABASE_URL=… \
  -e ALLOWED_ORIGINS='["https://chat.example.com"]' parley
```

Put HTTPS in front of it: sign-in cookies need it. Set `CLIENT_IP_HEADER` only if
your proxy overwrites that header on every request. Without it, everyone behind
the proxy shares one sign-in limit. Run a single copy, because that limit is
counted in memory.
