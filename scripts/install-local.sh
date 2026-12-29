#!/bin/sh
# Manual install / uninstall helper for OpenWrt / Kwrt targets.
# NOTE: Not executed automatically; run manually when ready to deploy.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

if [ "${1:-}" = "--uninstall" ]; then
	/etc/init.d/flowwall stop 2>/dev/null || true
	/etc/init.d/flowwall disable 2>/dev/null || true
	nft delete table inet flowwall 2>/dev/null || true
	rm -rf /usr/share/flowwall \
	       /usr/bin/flowwalld \
	       /usr/bin/flowwall-ctl \
	       /etc/init.d/flowwall \
	       /usr/libexec/rpcd/luci.flowwall \
	       /usr/share/luci/menu.d/luci-app-flowwall.json \
	       /usr/share/rpcd/acl.d/luci-app-flowwall.json \
	       /www/luci-static/resources/view/flowwall \
	       /tmp/flowwall \
	       /tmp/luci-indexcache* /tmp/luci-modulecache/*
	/etc/init.d/rpcd restart 2>/dev/null || true
	echo "FlowWall uninstalled cleanly."
	exit 0
fi

mkdir -p /usr/share/flowwall/flowwall /www
cp "$ROOT_DIR"/flowwall/*.py /usr/share/flowwall/flowwall/
cp -R "$ROOT_DIR"/luci-app-flowwall/root/* /
cp -R "$ROOT_DIR"/luci-app-flowwall/htdocs/* /www/
chmod 0755 /usr/bin/flowwalld /usr/bin/flowwall-ctl /etc/init.d/flowwall /usr/libexec/rpcd/luci.flowwall
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/*
/etc/init.d/rpcd restart
/etc/init.d/flowwall enable
/etc/init.d/flowwall restart
echo "FlowWall installed and started."
