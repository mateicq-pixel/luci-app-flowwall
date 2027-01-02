#!/bin/sh
# Standalone OpenWrt .ipk builder for FlowWall (no OpenWrt SDK required!)
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VERSION="2.5.11-1"
PKG_NAME="luci-app-flowwall"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

STAGE="$WORK/data"
CTRL="$WORK/control"
mkdir -p "$STAGE/usr/share/flowwall/flowwall" "$STAGE/www" "$CTRL"

cp "$ROOT_DIR"/flowwall/*.py "$STAGE/usr/share/flowwall/flowwall/"
cp -R "$ROOT_DIR"/luci-app-flowwall/root/* "$STAGE/"
cp -R "$ROOT_DIR"/luci-app-flowwall/htdocs/* "$STAGE/www/"
# Guard: ensure full signature packs are always bundled in every IPK release
for req in builtin.json learned.json private_imported.json; do
  if [ ! -s "$STAGE/etc/flowwall/signatures/$req" ]; then
    echo "ERROR: missing required signature pack $req" >&2
    exit 1
  fi
done

find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f -exec chmod 644 {} +
chmod 0755 "$STAGE/usr/bin/flowwalld" \
           "$STAGE/usr/bin/flowwall-ctl" \
           "$STAGE/etc/init.d/flowwall" \
           "$STAGE/usr/libexec/rpcd/luci.flowwall"

cat > "$CTRL/control" <<EOF
Package: $PKG_NAME
Version: $VERSION
Depends: libc, luci-base, rpcd, python3-light, python3-sqlite3, nftables
Section: luci
Architecture: all
Installed-Size: 65536
Description: FlowWall Zero-OAF DPI, Action Control & Unified Firewall
EOF

cat > "$CTRL/conffiles" <<EOF
/etc/flowwall/config.json
EOF

cat > "$CTRL/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
# 1. Auto-clean legacy backup/temp/bytecode residue on every install or upgrade
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* /tmp/flowwall/status_rpc.json /tmp/flowwall/live.json 2>/dev/null || true
rm -rf /usr/share/flowwall/__pycache__ /usr/share/flowwall/flowwall/__pycache__ 2>/dev/null || true
rm -f /usr/share/flowwall/*.pyc /usr/share/flowwall/flowwall/*.pyc 2>/dev/null || true
rm -f /www/luci-static/resources/view/flowwall/*.bak* /etc/flowwall/*.bak* /etc/flowwall/signatures/*.bak* /var/lib/flowwall/*.bak* 2>/dev/null || true
# 2. Ensure web static assets are readable by non-root nginx/uhttpd workers
for d in /www/luci-static/resources/flowwall /www/luci-static/resources/view/flowwall; do
  [ -d "$d" ] || continue
  find "$d" -type d -exec chmod 755 {} + 2>/dev/null || true
  find "$d" -type f -exec chmod 644 {} + 2>/dev/null || true
done
# 3. Ensure nginx sends Cache-Control: no-cache for FlowWall views (prevents Edge/Chrome stale JS cache)
if [ -d /etc/nginx/conf.d ]; then
  cat > /etc/nginx/conf.d/flowwall-nocache.conf <<'NGX'
location ^~ /luci-static/resources/view/flowwall/ {
    add_header Cache-Control "no-cache, must-revalidate" always;
}
NGX
  nginx -s reload 2>/dev/null || true
fi
/etc/init.d/rpcd reload 2>/dev/null || true
/etc/init.d/flowwall enable 2>/dev/null || true
/etc/init.d/flowwall restart 2>/dev/null || true
exit 0
EOF

cat > "$CTRL/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/flowwall stop 2>/dev/null || true
/etc/init.d/flowwall disable 2>/dev/null || true
nft delete table inet flowwall 2>/dev/null || true
exit 0
EOF

chmod 0755 "$CTRL/postinst" "$CTRL/prerm"
echo "2.0" > "$WORK/debian-binary"

(cd "$CTRL" && tar --numeric-owner --owner=0 --group=0 -czf "$WORK/control.tar.gz" .)
(cd "$STAGE" && tar --numeric-owner --owner=0 --group=0 -czf "$WORK/data.tar.gz" .)

OUT_DIR="$ROOT_DIR/dist"
mkdir -p "$OUT_DIR"
OUT_IPK="$OUT_DIR/${PKG_NAME}_${VERSION}_all.ipk"
(cd "$WORK" && tar --numeric-owner --owner=0 --group=0 -czf "$OUT_IPK" ./debian-binary ./control.tar.gz ./data.tar.gz)

echo "Built package: $OUT_IPK"
