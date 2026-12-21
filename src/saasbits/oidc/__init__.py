"""saasbits as an OpenID Connect provider: products sign their members in through it (see README: Connect a product).

keys.py         signing keys, encrypted at rest, rotation
store.py        clients, codes, tokens, consents and provider sessions in the database
clients.py      registering clients (admin console and `saasbits clients`)
server.py       the protocol, through Authlib
backchannel.py  back-channel logout delivery
provider.py     the provider of one app: claims, logout tokens, sign-out
"""

from .provider import Provider

__all__ = ["Provider"]
