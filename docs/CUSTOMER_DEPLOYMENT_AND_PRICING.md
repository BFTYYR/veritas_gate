# VERITAS-GATE: müşteri kurulumu, pilot ve fiyat

Bu belge satış ve kurulum akışını tek yerde toplar. Fiyatlar liste fiyatıdır; hukuki görüş değildir.

## 1. Akış (14 gün)

| Gün | Adım | Çıktı |
| :--- | :--- | :--- |
| 0 | Yönetici hakkı gerektirmeyen kurulum (`install_audit_pilot.bat`) | Kullanıcı hesabına kurulu pasif denetim, ağ trafiğine müdahale yok |
| 0-14 | Pasif pilot: `audit-only` modu, yalnız sayaç ve parmak izi yazar | `audit_ledger.db` (ham veri yok) |
| 7 | CISO raporu: `audit-report --db audit_ledger.db --out rapor.html` | A4 Shadow-AI risk raporu, mühürlü, KVKK/EU AI Act eşlemesiyle |
| 14 | Karar toplantısı | Team veya Enterprise teklifi |

Pilot için lisans gerekmez. Pilot planı (`pilot`) yalnız `audit-only` ve A4 raporunu kapsar.

## 2. Planlar

| Plan | Fiyat | Kapsam |
| :--- | :--- | :--- |
| Pilot | ücretsiz, 14 gün | `audit-only`, A4 rapor |
| Team | **499 $ / ay** | + `enforce`, FPE, sektör profilleri, `pack` |
| Enterprise | **2.500 $ / ay** | + SIEM dışa aktarım (CEF/ECS), AEGIS mührü, sınırsız koltuk |

Ticari çevrimdışı lisans anahtarı (`VG1.`) ve pilot paketi talepleri için: `behlulfaruk0@gmail.com`.

## 3. Çevrimdışı etkinleştirme (`VG1.`)

Satıcı tarafı (internet gerekmez, anahtar depo dışında durur):

```powershell
python -m veritas_gate.tools.fulfill_order keygen --out-dir D:\vendor_keys
python -m veritas_gate.tools.fulfill_order issue --key-path D:\vendor_keys\vg_private_<kid>.pem --org "Müşteri A.Ş." --tier team --seats 25 --days 30 --order-id A-1001 --out-dir D:\orders
```

`keygen` ve `issue`, özel anahtarı depo içine veya bir git çalışma ağacına yazmayı ya da oradan okumayı reddeder. `issue` her belirteci üretir üretmez kendi kendine doğrular ve TR + EN etkinleştirme metnini yazar.

Müşteri tarafı:

1. `license_<sipariş>.vg1` dosyasını `%USERPROFILE%\.veritas_gate\license.vg1` olarak kaydet.
2. Satıcının genel anahtarını `%USERPROFILE%\.veritas_gate\license_pub.pem` olarak kaydet.
3. `python -B -m veritas_gate license status` geçerli planı gösterir.
4. Özelliği kilitlemek için komuta `--require-license %USERPROFILE%\.veritas_gate\license.vg1` eklenir; plan yetmezse çıkış kodu 2.

Doğrulama tamamen yereldir; hiçbir veri gönderilmez. Süresi dolan lisans `EXPIRED`, kurcalanmış belirteç `BAD_SIGNATURE` verir.

## 4. Destek

Sorun olduğunda müşteri tek komut çalıştırır ve zip'i `behlulfaruk0@gmail.com` adresine e-postayla gönderir:

```powershell
python -B -m veritas_gate support-bundle --out destek.zip
```

Zip yalnız sürüm, sayaçlar, sağlık denetimi ve lisans durumunu (plan, bitiş) taşır; ham PII, API anahtarı, belirteç, kurum adı ve defter satırı içermez.

## 5. Kurulum özeti (yönetici hakkı yok)

- `install_audit_pilot.bat` kullanıcı klasörüne kurar; `uninstall_veritas_gate.bat` geri alır.
- Proxy yalnız `127.0.0.1` dinler; varsayılan `audit-only` hiçbir isteği değiştirmez.
- Kayıt defteri yalnız `HKCU` altındadır ve oturum açılışında başlatma isteğe bağlıdır.
