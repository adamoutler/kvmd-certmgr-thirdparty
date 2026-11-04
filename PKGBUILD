pkgname=kvmd-certmgr-thirdparty
pkgver=0.1.0
pkgrel=1
pkgdesc="PiKVM - HTTPS & Certificate Authority Manager (third-party)"
url="https://github.com/adamoutler/kvmd-certmgr-thirdparty"
license=(GPL)
arch=(any)
depends=(kvmd openssl python-aiohttp)
provides=(kvmd-certmgr kvmd-https-cert)
conflicts=(kvmd-certmgr)
replaces=(kvmd-certmgr)
install=$pkgname.install
source=(
	"$pkgname-$pkgver.tar.gz::$url/archive/v$pkgver.tar.gz"
	"$pkgname.install"
)
md5sums=(
	SKIP
	SKIP
)


package() {
	cd "$srcdir/$pkgname-$pkgver"

	install -Dm644 systemd/kvmd-certmgr.service "$pkgdir/usr/lib/systemd/system/kvmd-certmgr.service"

	install -dm755 "$pkgdir/usr/share/kvmd/certmgr/kvmd_certmgr"
	install -Dm644 kvmd_certmgr/__init__.py kvmd_certmgr/cert_engine.py kvmd_certmgr/server.py "$pkgdir/usr/share/kvmd/certmgr/kvmd_certmgr"

	install -dm755 "$pkgdir/usr/share/kvmd/extras/https"
	install -Dm644 extras/https/manifest.yaml extras/https/nginx.ctx-server.conf "$pkgdir/usr/share/kvmd/extras/https"

	install -dm755 "$pkgdir/usr/share/kvmd/web/extras/https"
	install -Dm644 web/extras/https/index.html web/extras/https/https.css web/extras/https/https.js web/extras/https/ssl.svg "$pkgdir/usr/share/kvmd/web/extras/https"

	install -dm700 "$pkgdir/etc/kvmd/ssl-ca"
}
