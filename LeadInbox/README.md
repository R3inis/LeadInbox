# Lead Inbox
ASP.NET Core 8 + PostgreSQL + Claude (rating) + Discord webhook.

## Env vars
| Name | Value |
|---|---|
| DATABASE_URL | Postgres URL (e.g. Neon) |
| PIN | inbox PIN |
| ANTHROPIC_API_KEY | Anthropic key |
| DISCORD_WEBHOOK_URL | Discord channel webhook |
| BASE_URL | public URL, e.g. https://xxx.up.railway.app |

## Deploy
1. Push to GitHub. 2. Create a Neon Postgres DB, copy its connection URL.
3. Railway/Render: new service from the repo (Dockerfile is detected), set the env vars above, generate a public domain.
4. Form: `/`  Inbox: `/inbox`

## Local
`dotnet run` with the env vars set (e.g. `export DATABASE_URL=... PIN=1234 ...`).
