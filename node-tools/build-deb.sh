#!/usr/bin/env bash
# Build generic zero-secret .deb package: homelab-mesh-node_1.0.0_all.deb
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/dist}"
PKG_NAME="homelab-mesh-node"
VERSION="1.0.0"
BUILD_ROOT="$(mktemp -d)"
trap 'rm -rf "$BUILD_ROOT"' EXIT

PKG_DIR="${BUILD_ROOT}/${PKG_NAME}_${VERSION}_all"
mkdir -p "${PKG_DIR}/DEBIAN" "${PKG_DIR}/usr/local/bin"

cp "${SCRIPT_DIR}/homelab-sendmail" "${PKG_DIR}/usr/local/bin/homelab-sendmail"
cp "${SCRIPT_DIR}/homelab-login-notify" "${PKG_DIR}/usr/local/bin/homelab-login-notify"
chmod 755 "${PKG_DIR}/usr/local/bin/homelab-sendmail" "${PKG_DIR}/usr/local/bin/homelab-login-notify"

cat >"${PKG_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: all
Depends: python3, curl, openssl
Maintainer: HomeLAB Mesh Maintainers <admin@example.com>
Description: HomeLAB Mesh Node toolkit (mailer + SSH login notifier)
 Zero-secret base toolkit for HomeLAB Mesh nodes. Configure node credentials
 through the Control Center enrollment flow (install.sh --hub ... --invite ...).
EOF

cat >"${PKG_DIR}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
if [ -f /etc/pam.d/sshd ] && ! grep -q "homelab-login-notify" /etc/pam.d/sshd; then
  echo "session optional pam_exec.so seteuid /usr/local/bin/homelab-login-notify" >> /etc/pam.d/sshd
fi
exit 0
EOF
chmod 755 "${PKG_DIR}/DEBIAN/postinst"

mkdir -p "$OUT_DIR"
dpkg-deb --build --root-owner-group "$PKG_DIR" "${OUT_DIR}/${PKG_NAME}_${VERSION}_all.deb"
echo "Built: ${OUT_DIR}/${PKG_NAME}_${VERSION}_all.deb"
