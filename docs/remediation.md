# Güvenlik bulgusunu düzeltme

1. `codentum-security audit --target . --format json --output audit.json` ile rapor alın. Gerekli araçlar için `doctor` sonucunu kontrol edin. Eksik ve hatalı taramaları tamamlamadan kapsamlı kontrol yapıldığını varsaymayın.
2. Önce gerçek secret ve kritik bulguları değerlendirin. Kod konumunu, kullanıcı girdisinin kaynağını, yetkilendirmeyi ve etkiyi inceleyin. Çalıştırmadan görülen bir kalıp tek başına kesin zafiyet değildir.
3. Raporun `guidance` bölümündeki öneri genel bir başlangıçtır; framework ve iş kurallarına uygun somut değişiklik ve regresyon testini hazırlayın. Örneğin SQL'i parametreli sorguya çevirmeyi önerirken fonksiyon çağrılarını ve davranış uyumluluğunu gözden geçirin.
4. Değişiklik ve gerekiyorsa bağımlılık güncellemesi için kullanıcı onayını alın. Gerçek bir sızıntıda anahtarı kopyalamadan iptal/rotasyon sürecini başlatın. Anahtar geçmişte yayınlandıysa ayrıca `codentum-security scan --tool gitleaks-history --target .` ile yerel Git geçmişini inceleyin.
5. İlgili testleri ve taramayı yeniden çalıştırın. Tenant bulgularında en az iki test hesabı ile hem izinli hem izinsiz erişim, listeleme, güncelleme ve dışa aktarma senaryolarını değerlendirin. Canlı ortama veya staging'e istek göndermek için ilgili hedefe ayrıca yetki alın.
6. Aynı ayarlarla alınan iki JSON raporunu `codentum-security compare --before before.json --after after.json` ile karşılaştırın. Düzeltilenleri, yapılamayan testleri ve kalan riskleri raporlayın. AI veya tarayıcı bulgularının tamamen yok olması güvenlik garantisi değildir.

Claude Code'da `/codentum-security:security-audit` bu süreci uygular. MCP üzerinden diğer desteklenen istemciler CLI raporunu alabilir; istemcinin değişiklik ve izin davranışı kendi ayarlarına bağlıdır. İstediğinizde şu ifadeyle başlayabilirsiniz: “Bu projeyi Codentum Security ile incele; bulguları kanıtla, düzeltmeleri ve testleri öner, değişiklikleri uygulamadan onayımı al.”
