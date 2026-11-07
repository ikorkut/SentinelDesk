# SentinelDesk v0.3 — Mavi takım eklentileri

Bu sürüm v0.2 üzerine şunları ekler: güvenlik dashboard'u, IP / Tailscale kimliği engelleme (+ otomatik ban), host seviyesinde IP ve MAC engelleme, kopyalama / ekran görüntüsü caydırıcıları, Grafana log dashboard'u ve yerel test ortamı.

## 1. Ne eklendi

| Özellik | Nerede | Kim kullanır |
|---|---|---|
| Güvenlik dashboard'u (grafikler, en şüpheli istemciler, son olaylar) | `/admin` | admin + analyst |
| IP/CIDR ve Tailscale kullanıcısı engelleme (süreli/kalıcı) | `/admin` formu | yalnızca admin |
| Otomatik ban (15 dk içinde 20 hatalı giriş **veya** hız sınırındayken 10 ısrarlı deneme → `AUTO_BAN_MINUTES` kadar) | uygulama | otomatik |
| Break-glass CLI (UI'ya erişilemiyorsa) | `python -m app.manage_blocks` | sunucu yöneticisi |
| Host seviyesinde IP + MAC engelleme (nftables) | `scripts/hostblock.sh` | sunucu yöneticisi (root) |
| Filigran + kopyalama/sağ tık/yazdırma/PrintScreen/devtools tuşları engeli, odak kaybında içeriği gizleme | tüm giriş yapılmış sayfalar | otomatik |
| Bu denemelerin audit log'a yazılması (`client_*` olayları) | uygulama | dashboard'da görünür |
| Grafana "SentinelDesk – Security overview" dashboard'u (Loki) | `compose.monitoring.yaml` | mavi takım |
| Yerel test ortamı | `compose.dev.yaml`, `app/seed_demo.py` | sizin makineniz |

Ek olarak: güvenlik başlıkları middleware'i gerçekten kaydedildi (v0.2'de fonksiyon vardı ama çalışmıyordu), login'de hız sınırı artık pahalı Argon2 doğrulamasından **önce** kontrol ediliyor, audit tablosuna `client_label` ve `detail` sütunları eklendi (mevcut veritabanına açılışta otomatik eklenir).

**Kaldırıldı:** `compose.local.yaml`. Uygulamayı LAN'a düz HTTP ile açıyor ve `Tailscale-User-Login` başlığı taklit edilebildiği için hız sınırını aşmaya izin veriyordu. Yerel test için `compose.dev.yaml` kullanın (yalnızca 127.0.0.1).

## 2. Kendi makinenizde test (Docker yeterli)

```bash
cp .env.example .env          # yer tutucu değerler yerel test için yeterli
docker compose -f compose.yaml -f compose.dev.yaml up -d --build
docker compose exec app python -m app.bootstrap_admin     # admin oluştur
docker compose exec app python -m app.provision_user      # analyst / reporter oluştur
docker compose exec app python -m app.seed_demo           # dashboard için sahte olaylar
# tarayıcı: http://localhost:8000   (giriş yap → üst menüden Dashboard)
```

Test senaryoları (başka bir terminalde):

```bash
# 1) Başka bir "tailnet kullanıcısını" taklit et ve brute-force yap
for i in $(seq 1 25); do
  curl -s -o /dev/null -w "%{http_code}\n" -H "Tailscale-User-Login: red@example.com" \
       -d "username=admin&password=wrong$i" http://localhost:8000/login
done
# beklenen: ilk 5 deneme 200 (yanlış şifre sayfası), sonraki 10 deneme 429, sonrası 403 (otomatik ban, dev'de 5 dk)

# 2) Dashboard'dan veya CLI'dan IP engelle, X-Forwarded-For ile taklit et
docker compose exec app python -m app.manage_blocks add 203.0.113.9 --minutes 10
curl -s -o /dev/null -w "%{http_code}\n" -H "X-Forwarded-For: 203.0.113.9" http://localhost:8000/login   # 403
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/login                                   # 200
docker compose exec app python -m app.manage_blocks list
docker compose exec app python -m app.manage_blocks clear

# 3) Demo verisini temizle
docker compose exec app python -m app.seed_demo --purge
```

Tarayıcıda: giriş yapın, bir olay açın, metni seçmeyi / Ctrl+C / sağ tık / Ctrl+P / PrintScreen / başka pencereye geçmeyi deneyin. Dashboard'da `client_*` olayları görünmelidir. Dev modunda çerez adı `sd_session`'dır (Secure değil); production'da `__Host-sd_session`.

Monitoring'i yerelde denemek için `.env` içindeki `GRAFANA_ADMIN_PASSWORD` değerini değiştirip:

```bash
docker compose -f compose.yaml -f compose.dev.yaml -f compose.monitoring.yaml up -d
# http://localhost:3000  → Dashboards → SentinelDesk → "SentinelDesk – Security overview"
```

## 3. Debian / Tailscale sunucusuna kurulum

1. **Önce gizli bilgileri yenileyin.** v0.2 zip'inde dolu bir `.env` vardı; `POSTGRES_PASSWORD`, `IP_PEPPER`, `GRAFANA_ADMIN_PASSWORD` değerlerini sıfırdan üretin (`openssl rand -hex 32`). Bu zip'te `.env` yoktur.
2. README.md'deki Debian adımlarını izleyin (`.env`, `docker compose up -d --build`, admin oluşturma, `tailscale serve --bg 8000`). **`compose.dev.yaml` kullanmayın.**
3. `.env` içinde production için önerilenler: `TRUST_TAILSCALE_IDENTITY=true`, `TRUST_FORWARDED_FOR=false` (aşağıdaki doğrulamayı yapana kadar), `AUDIT_CLEAR_CLIENT=true`.
4. Host engellemeyi kurun:
   ```bash
   sudo ./scripts/hostblock.sh init
   sudo ./scripts/hostblock.sh install-service     # yeniden başlatmada kuralları geri yükler
   sudo ./scripts/hostblock.sh add-ip 203.0.113.7 2h
   sudo ./scripts/hostblock.sh add-mac aa:bb:cc:dd:ee:ff
   sudo ./scripts/hostblock.sh status
   ```
   Betik, SSH bağlantınızı ve varsayılan ağ geçidinin MAC'ini engellemeyi reddeder (`FORCE=1` ile aşılır). `DRY_RUN=1` komutları çalıştırmadan gösterir.
5. Monitoring: `docker compose -f compose.yaml -f compose.monitoring.yaml up -d`. Grafana yalnızca `127.0.0.1:3000`'de dinler. Tailnet'ten erişmek için: `sudo tailscale serve --bg --https=8443 http://127.0.0.1:3000`
6. Her gün/yarışma öncesi: `curl -fsS http://127.0.0.1:8000/healthz`, `docker compose ps`, dashboard'da olay akışını kontrol edin.

### Sunucuda bir kez doğrulayın: Serve `X-Forwarded-For` ekliyor mu?

Uygulama tailnet kullanıcısını `Tailscale-User-Login` ile tanır; engelleme ve hız sınırı için bu birincil anahtardır. IP bazlı engelleme için gerçek istemci IP'sini görmek gerekir. Serve'ün `X-Forwarded-For` gönderdiğini bu ortamda doğrulayamadım. Kontrol:

```bash
docker compose stop app
nc -l 127.0.0.1 8000            # (ncat/netcat-openbsd: nc -l 127.0.0.1 8000)
# başka bir tailnet cihazından https://<sunucu>.<tailnet>.ts.net/ açın; nc ham başlıkları basar
```
`X-Forwarded-For: 100.x.y.z` görürseniz `.env` içine `TRUST_FORWARDED_FOR=true` ekleyin. Görmezseniz IP engelleme yerine **Tailscale kullanıcısı** engellemesini kullanın (zaten otomatik ban da bunu yapar).

## 4. Sınırlar (bilmeniz gerekenler)

- **Ekran görüntüsünü gerçekten engellemek tarayıcıdan mümkün değildir.** Telefon kamerası, işletim sistemi araçları ve devtools engellenemez. Burada yapılan: kısayolları engelleme, odak kaybında içeriği gizleme, yazdırmayı kapatma, her sayfaya `kullanıcı · istemci · zaman` filigranı basma (ekran görüntüsünde sızdıranı gösterir), filigran silinirse sayfayı kilitleme, JavaScript kapalıysa içeriği gizleme ve tüm denemeleri audit log'a yazma. Sağ tık/kopyalama engeli yalnızca caydırıcıdır. Asıl kontrol: filigran + audit + rol yetkileri. Gerekirse `CONTENT_PROTECTION=false` veya `PROTECT_HIDE_ON_BLUR=false` ile kapatabilirsiniz.
- **MAC adresi** yalnızca aynı yerel ağ segmentindeki cihazlar için görünür. Router arkasından gelen trafikte MAC router'ındır; Tailscale üzerinden gelen trafikte MAC yoktur. Bu yüzden MAC engelleme uygulamada değil host'ta (`hostblock.sh`) yapılır ve tailnet istemcileri için Tailscale IP'si, tailnet ACL'i veya uygulama içi kimlik engeli kullanılır. MAC adresi kolayca taklit edilir.
- **IP engelleme ve Docker:** Docker/Serve arkasında her istek köprü adresinden (172.x) gelmiş gibi görünebilir. Bu yüzden `BLOCK_EXEMPT` (varsayılan: loopback + `172.16.0.0/12`) hiçbir zaman engellenemez ve otomatik banlanmaz. LAN'ınız `172.16.x.x` kullanıyorsa değeri düzenleyin.
- **Audit log'da istemci artık okunabilir** (tailnet kullanıcısı/IP) ve hatalı girişte denenen kullanıcı adı saklanır (ilk 48 karakter; biri şifreyi kullanıcı adı alanına yazarsa kayda girer). Bu, v0.2'deki "sadece hash" yaklaşımından bilinçli bir sapmadır, çünkü saldırgan atfı için gereklidir. Geri almak için `AUDIT_CLEAR_CLIENT=false`, `AUDIT_ATTEMPTED_USERNAME=false`.
- **Kendinizi kilitleme koruması:** dashboard sizin o anki istemcinizi engellemenize izin vermez; çok geniş ağlar (IPv4 /16'dan, IPv6 /48'den geniş) reddedilir. Otomatik ban yiyen biri `AUTO_BAN_MINUTES` sonra serbest kalır veya sunucudan `python -m app.manage_blocks clear` çalıştırılır.
- Engelleme listesi 5 saniyelik önbellekle okunur; değişiklik birkaç saniye içinde etkili olur.

## 5. Bu sürümde YAPILMAYANLAR (önceki listeden)

MFA/TOTP, oturumun Tailscale kimliğine bağlanması, request body boyut sınırı, Argon2 eşzamanlılık sınırı, imaj/bağımlılık sabitleme ve taraması, DB için ayrı salt-okunur/DML rolü, `audit_events` tablosunun değiştirilemez yapılması, Grafana alarm kuralları. İsterseniz sıradaki adım olarak ekleyebilirim.
