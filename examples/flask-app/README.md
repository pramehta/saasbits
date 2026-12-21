# Acme Notes: an example product

A small Flask app that signs its members in through saasbits with `saasbits-flask`: one page needs a feature
(`notes.share`), one needs a product role (`editor`). For families it asks for the `family` scope: `/family` lists a
parent's children with "play as", `/kids` is for children only (a child signed in with their own login, or a parent
playing as one), and a child's notes are kept under the child's `sub` and deleted when saasbits says the account
was deleted.

```sh
# in the saasbits checkout, with saasbits running on http://127.0.0.1:5000 and SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=1
# in its .env (development: the example's back-channel URI is on 127.0.0.1)
.venv/bin/pip install -e clients/flask
.venv/bin/saasbits clients add --name "Acme Notes" --product notes --first-party \
    --redirect-uri http://127.0.0.1:8001/auth/callback \
    --post-logout-uri http://127.0.0.1:8001/ \
    --backchannel-uri http://127.0.0.1:8001/auth/backchannel-logout
cd examples/flask-app
FLASK_SECRET_KEY=change-me FLASK_SAASBITS_ISSUER=http://127.0.0.1:5000 \
FLASK_SAASBITS_CLIENT_ID=<client_id> FLASK_SAASBITS_CLIENT_SECRET=<client_secret> \
FLASK_SAASBITS_EXTERNAL_URL=http://127.0.0.1:8001 \
  ../../.venv/bin/flask --app app:create_app run --port 8001
```

**Library mode**, the same app with saasbits inside it (no accounts server; its pages under `/accounts`):

```sh
.venv/bin/pip install -e . -e clients/flask
cd examples/flask-app
FLASK_SECRET_KEY=change-me FLASK_SAASBITS_MODE=library FLASK_SAASBITS_PRODUCT=notes \
FLASK_SAASBITS_EXTERNAL_URL=http://127.0.0.1:8001 FLASK_SAASBITS_COOKIE_SECURE=0 FLASK_SAASBITS_AUTO_MIGRATE=1 \
FLASK_SAASBITS_MANIFESTS=../../tests/fixtures/manifests SAASBITS_MAILER=console \
  ../../.venv/bin/flask --app app:create_app run --port 8001
```

The sign-out button is a POST form with the library's CSRF token (`templates/base.html`). The `notes` product's
manifest is in `tests/fixtures/manifests/notes.json` of the saasbits repository.
