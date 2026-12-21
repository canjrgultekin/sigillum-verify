# Sigillum tek işlem doğrulama standardı

Sürüm 1 · [English](verification-standard-en.md) · [JSON şeması](package-format.schema.json)

Bir `.sgseal` paketi tek bir işlem, işlemin bulunduğu arşiv grubunun imzalı başlığı ve işlemle başlık arasındaki bağı kuran özetlerden oluşur. Doğrulayıcı, ilgili kurum ve ortam için güvenilirliği ayrı bir kanaldan teyit edilmiş açık anahtarla işlem kaydının bütünlüğünü denetler. İşlem çevrimdışı yürür. Aynı gruptaki diğer işlemlere ve imza üreten özel anahtara ihtiyaç duyulmaz.

## 1. Girdiler ve güven ilişkisi

Paketi ve güvenilir açık anahtarı ayrı kanallardan edinin. Hangi anahtar parmak izinin hangi kurum ve ortama ait olduğunu kurumun yetkili ekibinden teyit edin. Önceki açık anahtarları, ilgili işlem kayıtlarının doğrulanması gereken süre boyunca koruyun. Belirli bir incelemede sonuçtaki işlem, kurum, ortam ve uygulama kimliklerini inceleme talebiyle karşılaştırın.

Anahtar dosyasında yalnızca bir PEM `PUBLIC KEY` bloğu bulunur. İçeriği, P-256 (secp256r1) eğrisini kullanan ECDSA açık anahtarının DER SubjectPublicKeyInfo gösterimidir. Bu gösterim eğri adını ve sıkıştırılmamış noktayı içerir. `keyId` için bu DER baytlarının SHA-256 özetini küçük harfli onaltılık biçimde yazın. Dosya adı yalnızca bir etikettir. Güvenilmeyen bir kaynaktan gelen anahtar veya sertifika tek başına imza sahibinin kimliğini kanıtlayamaz.

## 2. Kodlamalar

Her JSON belgesi, başında bayt sırası işareti bulunmayan UTF-8 kodlu tek bir nesne içerir. Yinelenen alan adlarını, JSON açısından geçersiz sayıları ve nesne sonrasındaki boşluk dışı karakterleri reddedin. Alan adlarında ve biçim sabitlerinde büyük ve küçük harf ayrımı vardır. Mantıksal değer ile tam sayı farklı türlerdir. Tam sayı alanlarında onluk tam sayı gösterimi kullanılır. Referans uygulama en fazla 128 düzey iç içe nesne ve dizi kabul eder.

UUID değerleri kısa çizgilerle ayrılan 8-4-4-4-12 biçimindedir. Sıfır UUID kabul edilmez. Karşılaştırırken değerleri UUID olarak okuyun. Her özet 32 baytı temsil eden 64 küçük harfli onaltılık karakterden oluşur. Zaman alanlarının sonunda saat dilimi farkı veya `Z` yer alır. Örnek bir değer `2026-01-01T12:00:01.1234567+00:00` olabilir. İkili alanlar için RFC 4648 standart Base64 alfabesi ve gerektiğinde dolgu karakterleri kullanılır. Kodlanmış metinlerde boşluk bulunmaz. Baytları yeniden Base64 biçimine dönüştürmek aynı metni üretmelidir.

## 3. Dış paket

En dıştaki JSON nesnesi tam olarak şu altı alanı içerir.

| Alan | Gereken değer |
|---|---|
| `format` | `sigillum.seal/1` |
| `header` | İmzalı grup başlığının özgün H baytlarının Base64 gösterimi |
| `signature` | DER kodlu ECDSA imzasının Base64 gösterimi |
| `transaction` | İşlem kaydının özgün T baytlarının Base64 gösterimi |
| `index` | Sıfırdan başlayan yaprak konumu. İmzalı işlem sayısından küçük olmalı |
| `proof` | Yapraktan köke sıralanmış en fazla 20 kardeş düğüm özeti |

H ve T baytlarını olduğu gibi koruyun. JSON'u yeniden yazmak, boşlukları düzenlemek, tarihleri dönüştürmek veya sayıların yazımını değiştirmek sonucu etkileyebilir. Dış paketin alanları arasındaki boşluklar H ve T değerlerini etkilemez.

## 4. İmzalı grup başlığı

| Alan | Gereken değer |
|---|---|
| `format` | `sigillum.batch/1` |
| `algorithm` | `ES256` |
| `keyId` | Güvenilir açık anahtarın parmak izi |
| `institutionId`, `environmentId`, `applicationId` | İmzaya dahil kurum, ortam ve uygulama UUID değerleri |
| `archiveId` | Arşiv UUID değeri |
| `sequence` | 1 ile 9223372036854775807 arasında tam sayı |
| `slot`, `sealedAt` | Üreticinin bildirdiği planlı dönem ve imzalama zamanı |
| `count` | 1 ile 1000000 arasında yaprak sayısı |
| `root` | Merkle ağacının kök özeti |
| `previous` | Önceki başlık özeti veya JSON null değeri |
| `inventoryHash`, `archiveHash` | Üreticinin imzaya bağladığı envanter ve arşiv özetleri |

İmzalı başlık ek alanlar taşıyabilir. `kind` mevcutsa değeri `data` olmalıdır. İsteğe bağlı `institution`, `environment` ve `application` alanları gösterim adı veya null değeridir. `rawBytes` ve `revision` mevcutsa negatif olmayan tam sayılardır. İmza denetiminde ek alanları çıkarmayın.

İmza girdisi sırayla `Sigillum.Batch.v1` ASCII metnini, tek bir LF baytını (`0a`) ve H baytlarının tümünü içerir. İlk iki bileşenin onaltılık gösterimi aşağıdadır.

```text
53 69 67 69 6c 6c 75 6d 2e 42 61 74 63 68 2e 76 31 0a
```

Önce `keyId` eşleşmesini kontrol edin. ECDSA imzasını bu girdinin bir kez hesaplanan SHA-256 özetiyle doğrulayın. İmza iki tam sayı içeren ASN.1 DER dizisidir. `ES256` bu biçimde kullanılan algoritmayı tanımlar. Dosyada JWS kapsayıcısı kullanılmaz. Bir kontrol başarısız olursa doğrulamayı durdurun.

## 5. İşlemin gruba ait olduğunun doğrulanması

Tek bir `00` baytından sonra T baytlarını ekleyip SHA-256 özetini alın. Bu değer yaprak özetidir. İç düğüm için sırasıyla tek bir `01` baytını, sol çocuğun 32 ham baytını ve sağ çocuğun 32 ham baytını birleştirin. Elde edilen 65 baytın SHA-256 özetini hesaplayın. Her düzeyde özetlerin ham baytlarını kullanın.

[RFC 9162 bölüm 2.1.3.2](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.3.2) içindeki üyelik doğrulama yöntemini uygulayın. Aşağıdaki eşdeğer anlatım kardeş düğümlerin yerini tarif eder.

1. Ağaç tek yapraklıysa sonuç yaprak özetidir. Kalan yolun boş, konumun sıfır olmasını şart koşun.
2. Daha büyük ağaçta yaprak sayısından kesin olarak küçük en büyük iki kuvvetini bölme noktası seçin. Kanıt yolunun sonundaki kardeş düğümü bu düzeyde kullanmak üzere çıkarın. Düğüm yoksa işlemi reddedin.
3. Konum bölme noktasından küçükse sol alt ağacı aynı konumla, bölme noktasını alt ağacın boyutu kabul ederek doğrulayın. Çıkarılan kardeş düğüm sağdadır.
4. Diğer durumda konumdan ve boyuttan bölme noktasını çıkararak sağ alt ağacı doğrulayın. Çıkarılan kardeş düğüm soldadır.
5. Çocukları özgün sıralarıyla birleştirin. Elde edilen kök özeti imzalı `root` değeriyle tam olarak eşleşmelidir.

Eksik veya artan kardeş düğümleri ve aralık dışındaki konumları reddedin. Dengesiz bir ağacın son yaprağı çoğaltılmaz. Beş yapraklı örneklerde 3 konumundaki işlem için üç kardeş, 4 konumundaki işlem için tek kardeş gerekir.

## 6. İşlem yapısı

T aşağıdaki alanları içerir.

| Alan | Anlamı |
|---|---|
| `format` | `sigillum.transaction/1` |
| `id`, `traceId` | İşlem ve iz UUID değerleri |
| `applicationId` | İmzalı uygulama UUID değeriyle eşleşir |
| `number` | 1 ile 9223372036854775807 arasında tam sayı olan işlem numarası |
| `startedAt` | İşlemin başlangıç zamanı |
| `limited` | Kayıt sırasında gözlemin sınırlı olup olmadığını gösteren mantıksal değer |
| `steps` | Önce üst adım, ardından her alt dal tamamen gezilerek sıralanan, boş olmayan özgün adım dizisi |

Her adımda T ile eşleşen `applicationId`, `transactionId` ve `traceId` değerleri, benzersiz `stepId`, `startedAt` zamanı, null olabilen `parentStepId`, `stepPath` ve sıralı `childStepIds` dizisi bulunur. Özgün ek alanlar yaprak özetine dahildir. Araç bağlantıları denetler. Uygulamaya özel veriler için iş kuralı değerlendirmesi yapmaz.

İlk adımın üst adımı null ve yolu `[1]` olmalıdır. Çocukları üst adımın bildirdiği sırayla ziyaret edin. Dizideki bir sonraki adım beklenen adım olmalıdır. Çocuk kendi üst adımını belirtir. Çocuğun yolu üst adımın yoluna 1 ile 4294967295 arasında tek bir tam sayı eklenerek oluşur. Kardeş sıraları kesin olarak artar. Bağlı adım üretmeyen çağrılarda sıra numaralarında boşluk olabilir. Her adım bir kez ziyaret edilmelidir. Eksik veya fazladan adım, yinelenen kimlik ya da değişen dal sırası doğrulamayı başarısız kılar. Geçerli bir kayıt `limited=true` değerini korur.

## 7. Başarılı doğrulamanın kapsamı

Başarılı sonuç, seçilen anahtarla paketin imzasını, işlemin imzalı gruba aidiyetini ve içindeki adım ilişkilerini doğrular. `sealedAt` üreticinin imzalı zaman bildirimidir. Tek dosyanın denetimi bağımsız bir zaman damgası, çevrimiçi iptal kontrolü, iş bilgilerinin doğruluğu, dönemin eksiksizliği veya güncel veritabanının içeriği hakkında güvence vermez. Arşivin tamamını doğrulamak ve güncel kayıtla karşılaştırmak için ayrı girdiler gerekir.

[Örnekler](../examples/) klasöründeki açık anahtarlar ve işlemler yapaydır. Bunları kurumdaki güvenilir anahtarlardan ayrı tutun. [Beklenen örnek sonuçları](../README.md#example-outcomes) bağımsız uygulamaların karşılaştırılmasına yardımcı olur.
