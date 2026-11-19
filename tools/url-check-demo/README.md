# URL checker demo page

`index.html` is a **harmless** page that imitates the traits of a phishing page, so the
"Check a URL" feature has something to detect during the presentation.

It is not a real site: the brand is fictional, a red banner says it is a demo, the form
cannot send anything (the submit is blocked), and the only script writes a line to the
browser console.

## What the checker should report

| Signal | Where it is in the page |
|---|---|
| Login form sends the password to another domain | `<form action="https://example.org/...">` |
| Obfuscated JavaScript | `eval(atob("..."))` at the end of the body |
| Automatic meta-refresh redirect | the `<meta http-equiv="refresh">` tag |
| Phishing wording next to a login form | "verify your account", "account has been suspended" |

It also links to a few domains and one documentation IP address, so the indicators card
is filled. Expected result once hosted over HTTPS: a **high** score, around 80.

A unit test in `crates/vt-api/src/url_check/inspect.rs` reads this file and checks that every
signal above is detected, so the page and the checker stay in step.

## Hosting it

The checker refuses localhost and private addresses on purpose (SSRF protection), so the
page must be reachable at a public address.

- **Temporary tunnel (recommended for the demo).** Serve the folder locally and expose it with a
  Cloudflare quick tunnel: `cloudflared tunnel --url http://localhost:8000`. No account, and the
  public URL disappears when you stop it.
- **Static host.** Netlify, Cloudflare Pages or GitHub Pages work, but their policies forbid
  phishing, and automatic filters may flag a fake login page. Keep the demo banner, delete the
  site after the presentation, and do not rely on it staying online.

Do not add a real brand name or a working form action.
