include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-flowwall
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=FlowWall Contributors

LUCI_TITLE:=FlowWall Zero-OAF DPI, Action Control & Unified Firewall
LUCI_DEPENDS:=+luci-base +rpcd +python3-light +python3-sqlite3 +nftables
PKG_ARCH:=all

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-flowwall/conffiles
/etc/flowwall/config.json
/etc/flowwall/policies.json
/etc/flowwall/signatures/custom.json
endef

define Build/Compile
endef

define Package/luci-app-flowwall/install
	$(INSTALL_DIR) $(1)/usr/share/flowwall/flowwall
	$(CP) ./flowwall/*.py $(1)/usr/share/flowwall/flowwall/
	$(CP) ./luci-app-flowwall/root/* $(1)/
	$(INSTALL_DIR) $(1)/www
	$(CP) ./luci-app-flowwall/htdocs/* $(1)/www/
	chmod 0755 $(1)/usr/bin/flowwalld
	chmod 0755 $(1)/usr/bin/flowwall-ctl
	chmod 0755 $(1)/etc/init.d/flowwall
	chmod 0755 $(1)/usr/libexec/rpcd/luci.flowwall
endef

$(eval $(call BuildPackage,luci-app-flowwall))
