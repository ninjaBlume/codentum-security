# Yetkilendirilmiş iki-tenant testi

Bu isteğe bağlı test, sahip olduğunuz ve özellikle bu test için yetkilendirdiğiniz **staging** ortamında, belirlediğiniz kaynaklara iki farklı kullanıcı hesabıyla ve anonim olarak GET isteği gönderir. Varsayılan `audit` komutunda veya MCP sunucusunda çalışmaz; kaynak kodunu değiştirmez. Bununla birlikte GET işlemlerinin uygulamaya bağlı yan etkileri olabilir. Üretim ortamında kullanmayın.

## Hazırlık

- Staging ortamı, adres, her test kaynağı ve iki farklı tenant hesabı için açık yetkiniz olmalı. Testin hedefe erişimini ağ kurallarıyla sınırlandırın; host adındaki `staging` kelimesi veya bu yazılım hedefin gerçek ortamını doğrulamaz.
- Her kaynak için ilk hesabın gerçekten yetkili, ikinci hesabın farklı tenant'a ait ve yetkisiz olması gerektiğini kendiniz doğrulayın. Yanlış test verisi yanlış sonuca yol açar.
- Uygulama bearer kimlik doğrulaması kabul etmeli. Token değerlerini yalnızca geçerli oturumun ortam değişkenleri aracılığıyla sağlayın; manifest dosyasına veya komut geçmişine yazmayın. Başka kimlik doğrulama türleri henüz desteklenmiyor.
- Yerel olmayan hedefte HTTPS zorunludur. Yönlendirmeler izlenmez, proxy ortam değişkenleri kullanılmaz. Sadece GET kullanılır; her vaka en fazla üç istek üretir. En fazla 50 vaka tanımlanabilir.

## Manifest

Aşağıdaki örneği kendi test ortamınız ve test verilerinizle değiştirin; yol query string veya URL içi kodlama içeremez. Vaka kimliği rapora yazılacağı için adında müşteri bilgisi veya gizli veri kullanmayın.

```json
{
  "origin": "https://staging.example.com",
  "owner_token_env": "TENANT_A_TEST_TOKEN",
  "other_token_env": "TENANT_B_TEST_TOKEN",
  "cases": [
    { "id": "invoice-owned-by-a", "path": "/api/invoices/test-invoice-a" }
  ]
}
```

İki token ortam değişkeninde sağlandıktan sonra, **belirlenen tam origin için açık onayınız ve staging doğrulamanız varsa**:

```sh
codentum-security tenant-probe \
  --manifest tenant-test.json \
  --authorize-origin https://staging.example.com \
  --confirm-staging \
  --format json --output tenant-result.json
```

`--authorize-origin` manifestteki origin ile birebir eşleşmelidir. Yanlış veya eksik onay, eksik/aynı token ya da geçersiz manifest varsa istek yapılmaz. Rapor var olan dosyanın üzerine yazılmaz. Tokenlar ve yanıt gövdeleri rapora alınmaz.

## Sonuçları yorumlama

- `possible-cross-tenant-access`: Sahip hesap ve diğer hesap 2xx, anonim istek ise 401/403/404 aldı. Bu **doğrulanmış zafiyet değildir**; kaynak herkese açık olabilir veya uygulama giriş sayfasını 200 ile döndürebilir. Yanıtın içeriğini ve iş kurallarını yetkili olarak ayrıca inceleyin.
- `inconclusive-public-or-unauthenticated`: Anonim ve diğer hesap da 2xx aldı; kaynak herkese açık olabilir veya tüm istekler giriş sayfasına yönlendirilmeden 200 dönüyor olabilir.
- `denied`: Sahip hesap 2xx, anonim istek 401/403/404 ve diğer hesap 403/404 aldı. Bu yalnızca test edilen kullanıcılar, yöntem ve kaynak için bir sonuçtur; genel tenant izolasyonunun kanıtı değildir.
- `inconclusive`: Sahip hesabın erişimi doğrulanamadı, istek başarısız oldu, yönlendirme gerçekleşti veya diğer yanıt açıkça sınıflandırılamadı. Diğer hesabın 401 yanıtı bu gruptadır çünkü token geçersiz olabilir. Sorunu inceleyip tekrar deneyin.

İstek yalnızca HTTP durumunu karşılaştırır. Yanıt gövdelerindeki tenant sahipliğini, liste uçlarını, rol seviyelerini, POST/PUT/DELETE işlemlerini veya iş akışlarını doğrulamaz. Bu sınırlamalar için güvenli test senaryoları ve kullanıcı onayıyla ek doğrulama gerekir.

Otomasyonda `--fail-on-findings` olası tenantlar arası erişimde, `--fail-on-incomplete` ise belirsiz veya herkese açık görünen sonuçta rapor yazıldıktan sonra sıfır dışı çıkış sağlar. Bu bayraklar olmadan çıkış kodu yalnızca çalıştırma hatasını gösterir.
