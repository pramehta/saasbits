# Theming: saasbits' pages in your product's look

saasbits' pages (sign-in, sign-up, password reset, email confirmation, the account page and the rest) come with a
plain neutral theme. A product can dress them in its own look, its own layout, logo, fonts, colours and wording,
while saasbits keeps doing the work: CSRF, rate limits, invitations, password rules, security headers. The same
settings work on the accounts server and in library mode.

Three levels, pick the smallest that does the job:

1. **Colours and logo only**: `SAASBITS_BRAND_NAME`, `SAASBITS_BRAND_COLOR`, `SAASBITS_LOGO_URL` (README).
2. **Extra CSS** over saasbits' own pages: `SAASBITS_STYLESHEET_URLS` (and `SAASBITS_STATIC_DIR` to serve the files).
3. **Your own templates**: `SAASBITS_TEMPLATE_DIR`, replacing `base.html` and any page you want, with your own
   wording through `SAASBITS_TEMPLATE_CONTEXT`.

## Settings

| Setting | Default | What it is |
| --- | --- | --- |
| `SAASBITS_TEMPLATE_DIR` | *(none)* | A folder of templates searched **before** saasbits' own (a Jinja `ChoiceLoader`). A file named like one of saasbits' templates replaces it. saasbits' own templates stay reachable as `saasbits/<name>`, so a theme can extend the original: `{% extends "saasbits/base.html" %}`. |
| `SAASBITS_STATIC_DIR` | *(none)* | A folder of the theme's own files (CSS, images, fonts, scripts), served by saasbits at `<saasbits>/theme/<file>`: `url_for('theme_static', filename='site.css')`, or `theme_url('site.css')` in a template. Same origin as the pages, so the default CSP allows them. Files outside the folder are never served. |
| `SAASBITS_STYLESHEET_URLS` | *(none)* | Stylesheets added to every page by saasbits' `base.html`, comma-separated, in order: a path on the same site (`/static/site.css`; library mode: the product's own files) or an `https://` address. The origin of an absolute address is added to the CSP's `style-src`. Anything else (`//host`, `javascript:`, a relative path) refuses to start. |
| `SAASBITS_SCRIPT_URLS` | *(none)* | The same for scripts (loaded with `defer`; origins added to `script-src`). Inline scripts stay blocked by the CSP: put a theme's script in a file. |
| `SAASBITS_CSP_EXTRA` | *(none)* | More CSP sources, directives separated by `;`, e.g. `font-src https://fonts.gstatic.com`. Each directive's sources are added to that directive of the page CSP, or the directive is added. |
| `SAASBITS_TEMPLATE_CONTEXT` | *(none)* | A callable, or `"package.module:attribute"` naming one, called as `fn(lang=<language code>)` for every page rendered; the dict it returns adds template variables (your wording function, your links). saasbits' own variables win over a key of the same name. Called inside saasbits' request: keep it fast and free of side effects. |

All six are ordinary settings: environment variables (or the env file) on the accounts server; `app.config` or
`SAASBITS_*` environment variables in library mode, where they pass through to saasbits' app like the other
`SAASBITS_*` settings. A callable `SAASBITS_TEMPLATE_CONTEXT` can only be given in Python (`create_app(config)` or
`app.config`); from the environment, name it as `module:attribute` on the accounts server's `PYTHONPATH`.

### Serving the theme's files and the CSP

saasbits' pages send a strict Content-Security-Policy: `style-src 'self'; script-src 'self'; font-src` (by default)
`'self'`, no inline scripts or styles. A theme's files can come from:

- **The theme folder** (`SAASBITS_STATIC_DIR`): served by saasbits itself, on its own origin. Works the same in both
  modes. Best for the accounts server, which runs apart from the product.
- **The product's own static files** (library mode only): `/static/...` is the same origin as saasbits' pages
  (mounted under `/accounts`), so `SAASBITS_STYLESHEET_URLS=/static/site.css` needs no CSP change.
- **Another site** (a font service, a CDN): put its address in `SAASBITS_STYLESHEET_URLS` / `SAASBITS_SCRIPT_URLS`
  (its origin is added automatically) and whatever it loads in turn in `SAASBITS_CSP_EXTRA`, e.g. web fonts:
  `SAASBITS_STYLESHEET_URLS=https://fonts.googleapis.com/css2?family=Inter` and
  `SAASBITS_CSP_EXTRA=font-src https://fonts.gstatic.com`.

A CSS file's own `url(...)` references resolve against the CSS file's address, so keep a theme's images next to its
stylesheet (same folder, same origin).

## The stable contract

saasbits keeps these names working across minor versions (0.9.x and later 0.x releases list any change in the
CHANGELOG under **Theming**). Anything not listed here (CSS class names, the markup inside saasbits' own
templates, private variables) may change.

### Templates

Every page extends `base.html`. Replacing `base.html` restyles every page at once; replacing a page template
changes that page only. The page templates, with the variables each one gets beyond the common ones:

| Template | Page | Variables |
| --- | --- | --- |
| `login.html` | Sign in (adults; and the player sign-in when families are on) | `email`, `next`, `mode` (`""` or `"child"`), `username`, `paused`, `adult_name`, `continue_as` (optional) |
| `signup.html` | Create an account | `form` (`name`, `email`), `invite`, `family_invite` (or none), `invite_only`, `closed`, `next` |
| `signup_sent.html` | "Check your email" after signing up | `email`, `next` |
| `forgot.html` | Ask for a password reset link | `sent`, `next` |
| `reset.html` | Choose a new password (the link from the mail) | `bad`, `email`, `min_pw` |
| `verify.html` | The email confirmation link | `bad`, `email`, `has_password`, `next` |
| `verify_first.html` | "Confirm your email first" | `client` (`name`), `user` |
| `confirmed.html` | Email confirmed, on to the product | `client` (`name`), `target` |
| `logged_out.html` | Signed out (accounts server) | none |
| `logout_confirm.html` | "Sign out?" (accounts server) | `client` (or none) |
| `error.html` | Error pages | `code`, `message` |
| `billing.html` | Plan and billing (1.0) | `interval`, `intervals`, `me`, `orgs`, `offer` |
| `admin_product.html` | A product's console page (1.0) | `m`, `view`, `plans`, `resolved`, `members`, ... |
| `_macros.html` | `csrf()` (the hidden CSRF field) and `google_button(next)` | |

The other templates (`account.html`, `org.html`, `org_new.html`, `invite.html`, `family*.html`, `child_home.html`,
`ask_parent.html`, `consent.html`, `admin.html`, `oidc_error.html`) may be replaced too, but their variables are not
part of the contract yet: copy the current template and keep it in step with the CHANGELOG. They look right in a
replacement `base.html` as long as it loads `saasbits.css` (or styles their classes).

**What a page template must keep:** the form's `method="post"` and `action` (the same `url_for(...)` as saasbits'
template, or none to post to the same address), the field names (`email`, `password`, `again`, `name`, `next`,
`username`, `mode`, `action`), the hidden CSRF field (`{{ csrf() }}` from `_macros.html`, or
`<input type="hidden" name="csrf" value="{{ csrf_token() }}">`), and `{{ captcha_html }}` where saasbits' template
has it. Keep `autocomplete` values: password managers depend on them.

### Blocks of `base.html`

| Block | What it holds |
| --- | --- |
| `title` | The page title (before ` · <brand>`). |
| `head` | Extra tags at the end of `<head>` (empty). |
| `body_class` | The `<body>` element's class (empty). |
| `header` | The top bar: brand and navigation. |
| `main_class` | The `<main>` element's class: `narrow` (forms) or `wide` (the account and admin pages). |
| `content` | The page itself. |
| `footer` | The footer. |

A replacement `base.html` (one that does not extend `saasbits/base.html`) must: define `content` (pages put
everything there), `title` and `main_class`; show the flashed messages (`get_flashed_messages(with_categories=true)`,
categories `ok` and `error`); keep `<meta name="csrf" content="{{ csrf_token() }}">` (saasbits' tests and scripts
read it); set `<html lang="{{ lang }}">`; and link `stylesheet_urls` and `script_urls` if it wants those settings
to keep working. Sign-out is a POST form to `url_for('auth.logout')` with the CSRF field.

### Variables on every page

| Variable | What it is |
| --- | --- |
| `_(key, **places)` | saasbits' wording in the page's language (`content/<lang>/*.json`; `SAASBITS_CONTENT_DIR` overrides entries). |
| `lang` | The page's language code. |
| `csrf_token()` | This browser's CSRF token. |
| `user` | The signed-in member (`name`, `email`, `kind`...) or none. |
| `is_child`, `is_super_admin` | About the signed-in member. |
| `brand` | `name`, `logo`, `support`, `privacy`, `terms` (from the `SAASBITS_*` brand settings). |
| `app_name` | The product's name (`SAASBITS_APP_NAME`, else the brand name). |
| `families_on` | `SAASBITS_FAMILIES`: show nothing about families, children or the player sign-in when false. |
| `google_on` | Google sign-in is configured. |
| `captcha_html` | The captcha's markup (empty when none). |
| `min_pw` | The shortest password allowed. |
| `stylesheet_urls`, `script_urls` | The settings, as lists. |
| `theme_url(filename)` | The address of a file in `SAASBITS_STATIC_DIR` (none when that is not set). |
| `request`, `url_for`, `get_flashed_messages` | Flask's. |

### View as, in the product's own pages (library mode)

`{{ saasbits_view_as() }}` (in the product's layout) renders one of two blocks, both plain HTML meant to be styled
by the product's CSS: `form.saasbits-view-as-pick` (the picker a super admin sees: a `label` with a `select`, and a
`button`) and `div.saasbits-view-as[role=status]` (the banner while viewing as someone: a `span` and a `form` with a
`button`). These two class names are part of the stable contract.

Plus whatever `SAASBITS_TEMPLATE_CONTEXT` returns.

### Endpoints for links

`auth.login` (`next`, `mode`), `auth.signup` (`next`), `auth.forgot` (`next`), `auth.logout` (POST),
`google.start` (`next`), `account.page`, `home`, `theme_static` (`filename`), `static` (saasbits' own files:
`saasbits.css`), `brand_css`. In library mode they are under the accounts path (`url_for` adds it).

## Example: a product theme in library mode

```text
myproduct/
  saasbits_theme/
    templates/
      base.html      the product's header, footer and fonts around {% block content %}
      login.html     the product's sign-in card
      signup.html
    __init__.py      words(lang) -> {"t": <the product's wording function>}
```

```python
app.config.update(
    SAASBITS_MODE="library",
    SAASBITS_TEMPLATE_DIR=str(Path(__file__).parent / "saasbits_theme" / "templates"),
    SAASBITS_STYLESHEET_URLS=["/static/site.css"],  # the product's own CSS: same origin
    SAASBITS_TEMPLATE_CONTEXT="myproduct.saasbits_theme:words",
)
```

`login.html` then keeps saasbits' form and fields and uses the product's markup and wording:

```jinja
{% extends "base.html" %}
{% from "_macros.html" import csrf with context %}
{% block title %}{{ t("login.title") }}{% endblock %}
{% block content %}
<div class="my-card">
  <h1>{{ t("login.title") }}</h1>
  <form method="post" action="{{ url_for('auth.login') }}">
    {{ csrf() }}<input type="hidden" name="next" value="{{ next }}">
    <label>{{ t("login.email") }}<input name="email" type="email" autocomplete="username" required value="{{ email }}"></label>
    <label>{{ t("login.password") }}<input name="password" type="password" autocomplete="current-password" required></label>
    <button type="submit">{{ t("login.button") }}</button>
  </form>
  <a href="{{ url_for('auth.forgot', next=next or None) }}">{{ t("login.forgot") }}</a>
</div>
{% endblock %}
```

On the accounts server the same folder works with `SAASBITS_TEMPLATE_DIR=/srv/theme/templates`,
`SAASBITS_STATIC_DIR=/srv/theme/static` (the CSS, referenced with `theme_url('site.css')`) and
`SAASBITS_TEMPLATE_CONTEXT=saasbits_theme:words` with the theme's folder on `PYTHONPATH`. One accounts server serves
one theme: products that share it share its look.

## Families off

With `SAASBITS_FAMILIES=0` the sign-in page shows no player ("child") switch, `?mode=child` and `login_hint=child`
are ignored, and the account page shows no family section. A product with no children's profiles should switch
families off rather than hide the switch in its theme.
