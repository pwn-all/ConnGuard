#!/bin/sh
# certbot renews in standalone mode on TCP 80, which connguard holds.
systemctl stop connguard 2>/dev/null || true
