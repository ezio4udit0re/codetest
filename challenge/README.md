# 📄 Filtered Reader

**Category:** Web / LFI
**Difficulty:** Medium–Hard
**Flag format:** `CTF{...}`

> A developer built a tiny template loader and read a few "how to prevent LFI"
> blog posts along the way. He added a blacklist he is *very* proud of.
> The source of `index.php` is readable — audit it and read a file you
> should not be able to.

## Run it

```bash
docker compose up --build -d
# → http://localhost:8080/
```

Try:
- `http://localhost:8080/?page=home`
- `http://localhost:8080/?page=about`
- `http://localhost:8080/?page=../../etc/passwd`  ← blocked 😉

## Goal

Read the flag file. It lives at the filesystem root as `/flag_<random>.txt`
and is readable by the `www-data` web user — but you can't just include it by
name, and the usual LFI wrappers are filtered.

The intended solution uses a **modern, publicly documented** primitive. If
`../`, `data:`, `php://input`, and friends are all dead ends, ask yourself:
*what's the one `php://` stream the developer forgot about?*
