# Codentum Security kullanım kılavuzu

[English project overview](../README.md)

MIT lisanslı, Go ile geliştirilmiş, tek başına çalışabilen yerel güvenlik denetim aracı. Yapay zekâ, API anahtarı veya ücretli hizmet gerektirmez. macOS, Linux ve Windows hedeflenir; harici tarayıcılar ayrı kurulur. AI entegrasyonları isteğe bağlı istemcilerdir, motorun çalışması için gerekli değildir.

## Gerçek kapsam ve sınırlar

| Yetenek | Durum |
| --- | --- |
| Teknoloji tespiti | Laravel/PHP, Node, React, Express, NestJS, Docker, OpenAPI ve yaygın lockfile işaretleri. |
| SAST | Yerel Semgrep ile eval ve JS/TS istek verisinin SQL veya shell işlemlerine akışı için dört gömülü kural; `--semgrep-rules` ile önceden incelenmiş yerel kurallar. Kapsamlı kural seti **değildir**. |
| Secrets | Kurulu Gitleaks ile çalışma ağacı. `gitleaks-history` seçildiğinde erişilebilir yerel commit değişiklikleri ayrıca taranır. |
| SCA / Docker | Trivy yerel güvenlik açığı ve yanlış yapılandırma taraması; önceden hazırlanmış veritabanı gereklidir. |
| npm / Composer | `--network-audits` ile kök lockfile denetimi; paket metadata'sı registry hizmetlerine gider. Script ve pluginler kapalıdır. |
| DAST | ZAP baseline, sadece açık yetki ve staging onayıyla. Aktif saldırı taraması uygulanmaz. |
| API, veritabanı, tenant | İsteğe bağlı ve açıkça yetkilendirilmiş iki hesaplı staging GET karşılaştırması; Go motorunda PHP ve JavaScript/TypeScript için yerel, satır bazlı sezgisel kontroller: doğrulanmamış JWT decode kullanımı, wildcard CORS, string ile oluşturulan SQL, request verisinden tenant ID ve doğrudan nesne sorguları. Bulgular kanıtlanmış açık değildir; kapsam ve sınırlamalar aşağıdadır. |
| Rapor | Markdown, JSON, SARIF 2.1.0 ve HTML; bulgulara göre önceliklendirilmiş genel düzeltme ve doğrulama önerileri. SARIF'in GitHub'a gerçek yüklemesi bu sürümde test edilmedi. |
| MCP | stdio üzerinden sabit bir proje kökünde çalışan tek salt okunur audit aracı. |
| Update | Otomatik güncelleme **uygulanmadı**. Komut bilgilendirip hata koduyla çıkar. |

## Kurulum

Kaynak derlemek için Go 1.27.4 veya daha yeni, desteklenen bir Go sürümü kullanın. Bu alt sınır [Go standart kitaplığındaki güvenlik düzeltmesini](https://pkg.go.dev/vuln/GO-2026-6859) içerir. Kaynağı güvenilir bir yerde inceleyin ve repo kökünde:

```sh
go test ./...
go install ./cmd/codentum-security
```

Go'nun bin dizinini (`go env GOBIN`; boşsa `go env GOPATH` altındaki `bin`) PATH'e ekleyin. Bu işlem `codentum-security` komutunu kullanıcı hesabındaki projelerden erişilebilir yapar; yönetici ayrıcalığı gerekmez. Windows'ta PowerShell'de de aynı Go komutları kullanılabilir ve PATH'e `%USERPROFILE%\go\bin` eklenebilir. Alternatif: `go build -o codentum-security ./cmd/codentum-security`; ardından mevcut ikiliyi başka bir PATH dizinine **üzerine yazmadan** kopyalamak için `codentum-security install --dir /mevcut/bin` kullanın. Windows'ta uygun bir Windows yolu verin. `install` güvenlik tarayıcılarını indirmez.

[Semgrep CE](https://semgrep.dev/docs/getting-started/), [Gitleaks](https://github.com/gitleaks/gitleaks), [Trivy](https://trivy.dev/latest/getting-started/installation/), npm, Composer ve Docker/ZAP isteğe bağlıdır ve resmi kaynaklardan kullanıcı tarafından ayrı kurulur. Eksik araçlar `skipped`, çalışıp sonuç alınamayanlar `failed` görünür. Eklenti hiçbir aracı, imajı, kuralı veya veritabanını otomatik kurmaz.

## Kullanım

```sh
codentum-security version
codentum-security doctor
codentum-security audit --target /proje/yolu
codentum-security scan --target /proje/yolu --tool semgrep
codentum-security scan --target /proje/yolu --tool api
codentum-security scan --target /proje/yolu --tool openapi
codentum-security scan --target /proje/yolu --tool ci-config
codentum-security scan --target /proje/yolu --tool database
codentum-security scan --target /proje/yolu --tool tenant
codentum-security scan --target /proje/yolu --tool gitleaks-history
codentum-security audit --target /proje/yolu --format json --output audit.json
codentum-security report --input audit.json --format html --output audit.html
codentum-security report --input audit.json --format sarif --output audit.sarif
codentum-security compare --before before.json --after after.json --output changes.md
codentum-security init --output codentum-security.json
codentum-security audit --target /proje/yolu --config codentum-security.json
codentum-security update
```

`scan` ve `audit` aynı motordur; `scan --tool` tek aracı seçer. `--output` belirtilmezse rapor stdout'a yazılır; belirtilen dosya zaten varsa üzerine yazılmaz. `init` açıkça istenen yapılandırma dosyasını oluşturur; denetim bunu yalnızca `--config` ile kullanır. Hedef proje dosyaları değiştirilmez; araçlar geçici çalışma alanı kullanır. İşletim sistemi ve kullanılan yerel araçların kendi davranışları ayrıca değerlendirilmelidir.

Tarayıcılar uygulama ortam değişkenlerini miras almaz ve denetlenen dizindeki çalıştırılabilir dosyalar araç olarak kabul edilmez. Gitleaks yerleşik kurallarını kullanır. Trivy proje içindeki tarayıcı yapılandırmasını ve yoksayma dosyasını kullanmaz. Bu sınırlar işletim sistemi yalıtımının yerini tutmaz.

Trivy için kullanıcı tarafından ayrı ve güvenilir biçimde hazırlanmış önbelleği `--trivy-cache /ONBELLEK/YOLU` ile gösterin. Varsayılan çalışmada DB ve kontrol güncellemeleri kapalıdır; güncel veritabanı sağlanmazsa tarama eksik veya başarısız olabilir. npm/Composer yalnızca kullanıcının ağ erişimi ve bağımlılık metadata'sı paylaşımına açık onayıyla `--network-audits` kullanır. Bu araçlar proje registry yapılandırmasını okuyabilir; güvenilmeyen projelerde yapılandırmayı inceleyin. npm/Composer kök dizinde çalışır; monorepo alt projeleri ayrı taranmalıdır.

Çıkış kodu CLI hataları için sıfır dışıdır; varsayılan olarak bulgu veya eksik kontrol tek başına hata kodu üretmez. Otomasyonda `--fail-on-findings` bulgularda, `--fail-on-incomplete` atlanan, kısmi veya başarısız kontrollerde rapor yazıldıktan sonra sıfır dışı çıkış sağlar. `--fail-at high` gibi bir eşik, yalnızca seçilen önem düzeyi ve üzerindeki bulgularda hata kodu verir. Bütün bulgular raporda kalır. Önem düzeyi bilinmeyen bulguları da kapsamak için `--fail-on-findings` kullanın.

## Zafiyet raporunu okuma

- **Güvenlik duyurusu eşleşmesi (`advisory-match`)** paket yöneticisi veya tarayıcının bir bağımlılık için duyuru bildirdiğini gösterir. Rapor, sağlanabildiğinde paket adını, tespit edilen sürümü ve CVE ya da GHSA gibi duyuru kimliğini gösterir. Trivy düzeltilmiş sürümleri bildirebilir. npm'in önerdiği güncelleme ayrı alanda görünür.
- **İnceleme bulgusu (`review-lead`)** kod, yapılandırma, gizli anahtar veya zayıf yetkilendirme işaretine dikkat çeker. Bağlamı ve uygulamadaki etkisini doğrulayın.
- **Tarama kapsamı**, hangi kontrollerin tamamlandığını, atlandığını, eksik kaldığını veya hata verdiğini gösterir. Duyuru eşleşmesi, ilgili kod yolunun üretimde erişilebilir olup olmadığını tek başına belirlemez.

## Bulgu düzeltme akışı

Rapor, her bulgu türü için olası düzeltme ve doğrulama önerisi üretir. Bir AI istemcisinden bunları kod bağlamında değerlendirmesini, gerçek sorunu kanıtıyla açıklamasını ve somut değişiklik önermesini isteyebilirsiniz. Kaynak kodu veya bağımlılıkları değiştirmeden önce onayınız alınır. Düzeltmeden sonra odaklı test ve taramayı tekrarlayın; düşen uyarı tek başına güvenlik garantisi değildir. Ayrıntılar: [düzeltme rehberi](remediation.md).

## Sızıntı ve Git geçmişi

`scan --tool gitleaks` güncel çalışma dosyalarını, `scan --tool gitleaks-history` ise yerel Git geçmişini inceler. Geçmiş için Git ve Gitleaks kurulu olmalı. Hedef olarak kendi `.git` dizini bulunan checkout kökünü verin. Sığ checkout yarım kapsam olarak raporlanır. Rapor anahtarın değerini saklamaz. Gerçek bir anahtar bulunursa önce sağlayıcı üzerinden iptal edin veya yenileyin. [Sızıntı taraması rehberi](secrets.md).

## OpenAPI sözleşmesini inceleme

`scan --tool openapi`, `openapi` veya `swagger` adlı, `.json`, `.yaml` veya `.yml` uzantılı OpenAPI 3.0/3.1 belgelerinin HTTP işlemlerini inceler. Genel güvenlik ayarını, işlem düzeyindeki istisnaları ve tanımsız güvenlik şemalarını raporlar. Kasıtlı olarak herkese açık bırakılan işlemler de görünür. Araç API'ye istek göndermez. Desteklenmeyen YAML yapıları, OpenAPI 3.2 ve çözülmemiş yol referansları kapsama dahil olduğunda kontrol `partial` görünür. [OpenAPI kapsamı](openapi.md).

## GitHub Actions güvenlik denetimi

GitHub Actions dosyaları varsa varsayılan denetim bunları otomatik inceler. `scan --tool ci-config` yalnızca bu kontrolü çalıştırır. Rapor geniş token yetkilerini, sabitlenmemiş bağımlılıkları ve paylaşımı genişleten bazı ayarları işaretler. İş akışları yürütülmez. [CI kapsamı](ci-config.md).

## Düzeltmeden önce ve sonra

Aynı proje ve tarama ayarlarıyla üretilmiş iki JSON denetim raporunu `compare` ile karşılaştırın. Bulguları araç, kural, dosya, önem seviyesi ve açıklamaya göre sayar. Satır kaymaları tek başına yeni bulgu yaratmaz. Atlanan, kısmi, başarısız veya iki rapordan birinde bulunmayan kontroller karşılaştırma dışı kalır. Semgrep kural dosyasının parmak izi değiştiğinde veya iki rapordan yalnızca birinde bulunuyorsa Semgrep karşılaştırma dışında kalır. İki eski raporda da parmak izi eksikse önceki karşılaştırma davranışı kullanılır. Azalan sayı bir inceleme sinyalidir. Düzeltmeyi kapatmadan önce ilgili kodu ve regresyon testini doğrulayın.

Otomasyonda `--fail-on-new` ek bulgular varsa, `--fail-on-incomplete` herhangi bir kontrol karşılaştırılamıyorsa sıfır dışı sonuç verir. `--fail-on-new-at high` yalnızca yeni bulgulara önem eşiği uygular. Sonuç önce yazılır. Bilerek devre dışı bırakılan kontrollerle otomasyon kurarken, iki denetimde de aynı `scan --tool` seçimini kullanmak kapsamı netleştirir.

## Zorunlu güvenlik testlerini doğrulama

Projenizin kendi güvenlik testlerini çalıştırın ve JUnit XML sonuç dosyasını saklayın. Sürüm için zorunlu testleri `--expect` ile tek tek belirtin. Örnekteki kimlikleri projenizin gerçek sınıf ve test adlarıyla değiştirin.

```sh
codentum-security verify-tests --input test-results.xml \
  --expect 'AuthorizationTests::RejectAnonymousAccess' \
  --expect 'AuthorizationTests::RestrictTenantData' \
  --output security-test-results.md
```

Go projelerinde `go test -json -count=1` çıktısını `--input-format go-json` ile okuyabilirsiniz. Go test kimliği `paket/yolu::TestAdi` biçimindedir. JUnit için `classname::name` kullanılır. Kimliğin iki parçası da harf veya rakamla başlamalı, en fazla 200 karakter olmalı ve yalnızca ASCII harf, rakam, boşluk ve `_ . $ / -` işaretlerini içermelidir.

Başarısız, atlanan, eksik, tekrarlanan veya doğrulanamayan zorunlu test, komutun başarısız çıkmasına yol açar. Komut önce sonucu Markdown veya JSON olarak yazar. Ham test logları, hata mesajları ve seçilmeyen testlerin adları sonuç raporuna alınmaz. Test adlarına hassas değer koymayın. Sonuç dosyası en fazla 8 MiB olabilir.

Komut test başlatmaz ve bağlantı açmaz. Doğrulama, güvenilir test çalıştırıcısının aynı sürüm için ürettiği çıktıya dayanır. CI'da test çalıştırıcısının kendi çıkış durumunu da koruyun. Sonucun anlamı, testin gerçekten hangi erişim ve veri izolasyonu koşullarını denetlediğine bağlıdır.

## İki tenant ile staging testi

`tenant-probe`, yalnızca açıkça yetkilendirilmiş staging origin ve test kaynaklarında iki farklı hesabın GET erişimini karşılaştırır. Kimlik bilgileri sadece ortam değişkenlerinden alınır; yönlendirme izlenmez ve yanıt gövdeleri kaydedilmez. Başarılı HTTP yanıtı tek başına zafiyet kanıtı değildir. Test koşulları, izinler, manifest ve çalıştırma örneği için [tenant testi rehberine](tenant-probe.md) bakın.

## Staging ZAP baseline

ZAP spider hedefe HTTP istekleri gönderir, yan etkilere yol açabilir ve yönlendirmeleri izleyebilir. Gerçek kapsam izolasyonu bu aracın garantisi değildir. Komutu yalnızca **tam adrese açık izin verildiğinde**, adresin gerçekten production dışı staging olduğu doğrulandığında ve ortam uygun şekilde izole edildiğinde kullanın:

```sh
codentum-security scan --tool zap --target . --zap-url https://staging.example.com/ --authorize-zap --confirm-staging
```

İsteğe bağlı `--zap-network AG_ADI`, tarama konteynerini mevcut bir Docker ağına bağlar. Kapsamı sınırlandırmak için yalıtılmış bir ağ seçilebilir; bu seçenek tek başına ağ izolasyonu garantisi vermez.

Docker ve resmi `ghcr.io/zaproxy/zaproxy:stable` imajı önceden yerel olarak bulunmalıdır; araç `--pull=never` kullanır. Çalıştırmadan önce imajın kökenini ve özetini doğrulayın; `stable` değişebilir. Staging benzeri hostname kontrolü staging olduğuna kanıt değildir. Kimlik bilgisi, query veya fragment içeren URL'ler reddedilir. Çıktı yalnızca pasif uyarı kimliklerini içerir; ayrıntılı doğrulama ayrıca yapılmalıdır. `localhost`, konteyner içini ifade edebilir.

## Gizlilik ve yetki

Ham tarayıcı çıktısı rapora alınmaz; seçilmiş kural, paket ve dosya bilgileriyle sınırlıdır. Gitleaks %100 maskeleme ile çalışır. Ham bulgular dosyaya yazılmadan bellekte işlenir. Yaygın anahtar biçimlerine benzeyen rapor kimlikleri ve yollar ayrıca maskelenir. Yine de dosya adları, paket ve kural kimlikleri hassas bilgi içerebilir; paylaşmadan önce raporu inceleyin. `report` yalnızca bu aracın oluşturduğu güvenilir JSON raporlarını dönüştürür; keyfi JSON içindeki sırları temizleyen genel bir redaksiyon aracı değildir. Aracı yetkili olduğunuz projelerde kullanın. Manuel inceleme veya AI istemcileri, okudukları kodu kendi sağlayıcılarına gönderebilir.

Bu araç bulguları ipucu olarak sunar; eksik/atlanan kontroller veya sıfır bulgu güvenlik garantisi değildir. Kod değiştirme veya aktif saldırı özelliği yoktur. İsteğe bağlı tenant-probe açıkça yetkilendirilirse staging uygulamasına GET istekleri gönderir ve yan etkiler uygulamaya bağlıdır. Yetkilendirme, IDOR ve tenant ayrımı için manuel kontroller zorunludur. Bu kontroller yalnızca sınırlı PHP ve JS/TS kalıplarını satır satır eşleştirir; çok satırlı ifadeleri, veri akışını, framework middleware ve policy zincirini, veritabanındaki gerçek izinleri veya canlı endpoint davranışını doğrulamaz. Güvenli kod için de uyarı verebilir; bulgu olmaması tenant izolasyonunu kanıtlamaz. 2 MiB üzeri ve okunamayan dosyalar `partial` durumu olarak bildirilir. Kontrol listesi `skills/security-audit/REVIEW.md` dosyasındadır.

## Entegrasyonlar

`integrations/` dizininde Codex, Gemini CLI, Cursor, GitHub Copilot ve Claude Code için örnek MCP yapılandırmaları bulunur. Mutlak proje yolunu düzenleyip ilgili istemcinin yapılandırmasına birleştirin. Sunucuyu doğrudan `codentum-security mcp --root /proje/yolu` ile çalıştırabilirsiniz; stdio JSON-RPC sunar, dinleme portu açmaz. MCP aracı yalnızca başlangıçta sabitlenen dizini tarar; ZAP ve ağ denetimini açamaz. MCP sunucusu 2025-06-18 stdio oturum açılışını destekler. İstemcilerin sürümlerindeki yapılandırma ve izin farklarını kontrol edin; her istemciyle canlı entegrasyon testi yapılmamıştır.

Claude Code marketplace eklentisi isteğe bağlıdır ve sistemde kurulu Go CLI'yi çağırır. Repo için `claude plugin marketplace add /DEPO/YOLU`, ardından `claude plugin install codentum-security@codentum-security-marketplace --scope user` kullanın. `/codentum-security:security-audit` manuel inceleme yönergelerini başlatır. AI kullanımı isteğe bağlıdır.

GitHub Actions için örnek `integrations/github-actions.yml` dosyasındadır. Projenin kendi üç platformlu test/derleme CI tanımı `.github/workflows/ci.yml` içindedir; henüz yayın/release otomasyonu yoktur. Örnek, Codentum Security kaynaklarından rapor üretimini gösterir. Harici tarayıcıları çalıştıran bir CI kurulumu için seçilen araçları ve Trivy veritabanını ayrıca hazırlayın.

## Geliştirme

```sh
gofmt -w cmd internal
go vet ./...
go test ./...
go build ./cmd/codentum-security
```

Gerçek Semgrep, Gitleaks, Trivy, npm ve Composer ile isteğe bağlı uçtan uca test (fixture paket adları ilgili registry'lere gönderilir; gerçek kullanıcı proje verisi gönderilmez):

```sh
CODENTUM_E2E_NETWORK=1 CODENTUM_E2E_TRIVY_CACHE=/ONCEDEN_HAZIRLANMIS_TRIVY_CACHE go test ./internal/engine -run TestRealToolIntegration -v -count=1
```

ZAP için `TestRealZapIntegration` yalnızca açıkça yetkilendirilmiş, bilerek güvensiz bir staging fixture üzerinde kullanılabilir. `CODENTUM_E2E_ZAP_AUTHORIZED=1`, `CODENTUM_E2E_ZAP_TARGET` ve `CODENTUM_E2E_ZAP_NETWORK` değişkenlerini açıkça ayarlayın; örnek test sunucusu eksik güvenlik başlıkları döndürmelidir. Test canlı HTTP istekleri gönderir.

Bu test tüm beş aracın PATH üzerinde ve güncel bir Trivy DB önbelleğinin mevcut olmasını gerektirir. Sentetik secret bellek içinde üretilir, geçici fixture'a yazılır ve rapora girmediği doğrulanır. `testdata/e2e` bilerek güvenlik açığı içeren bağımlılık sürümleri ve kod kalıpları içerir; uygulama olarak dağıtmayın veya çalıştırmayın.

Detaylı mimari ve tehdit sınırları: [docs/architecture.md](architecture.md). Kaynak MIT lisanslıdır; harici araçlar kendi lisanslarına tabidir. Repo URL'sindeki Go modül adı yerel build için bir tanımlayıcıdır; projenin yayımlanmış olduğu anlamına gelmez.
