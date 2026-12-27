pkgname=omarchy-presence-unlock
pkgver=0.2.1
pkgrel=1
pkgdesc='BLE device presence unlock for Omarchy'
arch=('x86_64' 'aarch64')
url='https://github.com/mirceone/omarchy-presence-unlock'
license=('MIT')
install=packaging/omarchy-presence-unlock.install
backup=('etc/pam.d/omarchy-lock-presence')
depends=('bluez' 'pam' 'omarchy' 'hyprland' 'systemd')
makedepends=('cargo' 'clang')
source=("$pkgname-$pkgver.tar.gz::$url/archive/refs/tags/v$pkgver.tar.gz")
sha256sums=('bc97f313db7ee6bc02c8abf807486e99a423e74ff1a9b7d062547535876dc1b6')
options=('!debug')

prepare() {
  cd "$srcdir/$pkgname-$pkgver"
  export RUSTUP_TOOLCHAIN=stable
  cargo fetch --locked --target "$(rustc -vV | sed -n 's/host: //p')"
}

build() {
  cd "$srcdir/$pkgname-$pkgver"
  export RUSTUP_TOOLCHAIN=stable
  export CARGO_TARGET_DIR=target
  cargo build --frozen --release --workspace
}

package() {
  cd "$srcdir/$pkgname-$pkgver"
  install -Dm755 target/release/omarchy-presence-unlock "$pkgdir/usr/bin/omarchy-presence-unlock"
  install -Dm755 target/release/presenced "$pkgdir/usr/bin/presenced"
  install -Dm755 target/release/libpam_omarchy_presence_unlock.so "$pkgdir/usr/lib/security/pam_omarchy_presence_unlock.so"
  install -Dm644 packaging/presenced.service "$pkgdir/usr/lib/systemd/user/presenced.service"
  install -Dm644 packaging/presenced.path "$pkgdir/usr/lib/systemd/user/presenced.path"
  install -Dm644 packaging/omarchy-lock-presence.pam "$pkgdir/etc/pam.d/omarchy-lock-presence"
  install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
