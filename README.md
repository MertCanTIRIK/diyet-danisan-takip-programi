# DiyetAsist – Diyetisyen Danışan Takip Programı

[Türkçe](#türkçe) | [English](#english)

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tkinter](https://img.shields.io/badge/Tkinter-GUI-blue)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)

![Kısa tanıtım videosu / Short demo](docs/ekran-goruntuleri/tanitim.gif)

| | |
|---|---|
| ![Ana sayfa](docs/ekran-goruntuleri/02-ana-sayfa.png) Ana sayfa / Dashboard | ![Yeni danışan](docs/ekran-goruntuleri/04-yeni-danisan.png) Yeni danışan kaydı / New client |
| ![Danışanlar](docs/ekran-goruntuleri/03-danisanlar.png) Danışan listesi / Client list | ![Muhasebe](docs/ekran-goruntuleri/05-muhasebe.png) Muhasebe / Accounting |

<sub>Görüntülerdeki kişiler uydurmadır. / The people in the images are fictional.</sub>

---

## Türkçe

### Bu proje ne işe yarar?
Bir diyetisyenin günlük işlerini tek programda toplar: danışanların bilgileri, randevuları, diyet programları ve ödemeleri. "Bugün kim gelecek, bu danışanın hedef kilosu kaçtı, kim ne ödedi?" gibi soruların cevabını defter karıştırmadan bulursunuz. İnternet gerekmez, her şey kendi bilgisayarınızda çalışır.

### Nasıl kullanılır?
1. İlk açılışta **Kayıt Ol** ile bir hesap oluşturup giriş yaparsınız.
2. Sol menüden **Danışan İşlemleri → Yeni Danışan Girişi** ile danışanı kaydedersiniz.
3. **Tanı ve Tedaviler** bölümünden danışana öğün öğün diyet programı hazırlarsınız ve isterseniz yazdırırsınız.
4. **Muhasebe İşlemleri** bölümünden aldığınız ödemeleri girersiniz.
5. **Anasayfa** günün özetini ve randevu çizelgesini gösterir.

### Özellikler
- **Giriş ve kayıt:** Şifreler okunabilir hâlde değil, geri çevrilemeyen bir özet (PBKDF2) olarak saklanır. "Beni hatırla" seçeneği vardır.
- **Ana sayfa:** Planlanan, gelen ve beklenen danışan sayıları ile hızlı işlem kartları
- **Danışan kaydı:** İletişim bilgileri, ön tanı, tanı, medikal bilgiler, başlangıç ve hedef kilo
- **Diyet programları:** Kahvaltı, ara öğün, öğle ve akşam için öğün ve kalori planı, yazıcıdan çıktı alma
- **Şablonlar:** Sık kullandığınız planları kaydedip tekrar kullanma
- **Randevular:** Günlük danışan çizelgesi ve CSV (Excel'de açılabilen tablo) olarak dışa aktarma
- **Muhasebe:** Ödeme kaydı, tarihe göre filtreleme, hesap özeti ve CSV çıktısı
- **Ayarlar:** Dil, sistem adı, varsayılan diyetisyen, oturum süresi, şifre değiştirme, veritabanını yedekleme ve geri yükleme
- **İşlem günlüğü:** Önemli işlemler sonradan bakılabilsin diye kaydedilir.

### Kullanılan teknolojiler
| Teknoloji | Ne için kullanıldı? |
|---|---|
| **Python 3** | Programın kendisi |
| **Tkinter** | Pencereler ve formlar |
| **SQLite** | Bilgilerin saklandığı veritabanı |
| **Pillow** | Görseller |

### Veritabanı
Ayrı bir veritabanı programı kurmanız gerekmez. Program ilk açıldığında kendi klasöründe `diet_database.db` adlı tek bir dosya oluşturur ve bütün bilgileri orada tutar.

| Tablo | İçinde ne var? |
|---|---|
| `users` | Kullanıcı adı, e-posta, şifre özeti |
| `danisanlar` | Danışan bilgileri, tanı, kilo bilgileri, durum |
| `randevular` | Randevular |
| `diyet_programlari` | Öğün öğün diyet programları ve kaloriler |
| `diyet_sablonlari` | Hazır diyet şablonları |
| `odemeler`, `muhasebe` | Ödeme ve muhasebe kayıtları |
| `gunluk_cizelge` | Günlük danışan çizelgesi |
| `audit_log` | İşlem günlüğü |

> `diet_database.db` ve `remember.json` dosyaları GitHub'a yüklenmez. Gerçek danışan bilgilerini depoya eklemeyin.

### Kurulum
**1. Projeyi indirin.** İki yoldan biri yeterlidir:

- **Kolay yol:** Bu sayfanın üstündeki yeşil **Code** düğmesine basın, **Download ZIP** seçin ve inen dosyayı klasöre çıkarın.
- **Git ile:**
  ```bash
  git clone https://github.com/MertCanTIRIK/diyet-danisan-takip-programi.git
  cd diyet-danisan-takip-programi
  ```

**2. Python'u kurun.** [python.org](https://www.python.org/downloads/) adresinden Python 3.10 veya üstünü indirin. Windows'ta kurulum ekranındaki **"Add python.exe to PATH"** kutusunu işaretleyin, yoksa komutlar çalışmaz.

**3. Proje klasöründe bir komut penceresi açın.** Windows'ta klasörün adres çubuğuna `cmd` yazıp Enter'a basmanız yeterli.

**4. Gerekli paketi kurun:**
```bash
pip install -r requirements.txt
```

**5. Çalıştırın:**
```bash
python uygulama.py
```

**6. Hesap açın.** Giriş ekranında **Kayıt Ol** düğmesine basın.

### Sık karşılaşılan sorunlar
| Sorun | Çözüm |
|---|---|
| Sol menüde yazıya tıklayınca sayfa açılmıyor | Yazının yanındaki boş alana tıklayın. |
| `No module named PIL` | 4. adımdaki komutu çalıştırın. |
| Linux'ta `No module named tkinter` | `sudo apt install python3-tk` |
| Her şeye sıfırdan başlamak istiyorum | Programı kapatıp `diet_database.db` dosyasını silin. Bütün kayıtlar silinir. |

### Kendinize uyarlama
- **Sistem adı ve diyetisyen:** Program içindeki **Sistem Ayarları**. Ayarlar `settings.json` dosyasında durur.
- **Yeni danışan alanı:** `danisanlar` tablosuna sütun, `show_client_operations` formuna da aynı alanı ekleyin.
- **Hazır planlar:** Programdaki **Şablonlar** bölümü.
- **Renkler:** `uygulama.py` içindeki `#2c3e50` ve `#3498db` gibi renk kodları.

---

## English

### What does this project do?
It brings a dietitian's daily work together in one program: client records, appointments, diet programs and payments. You can answer questions like "who is coming today, what was this client's target weight, who has paid?" without going through notebooks. No internet is needed; everything runs on your own computer.

### How do you use it?
1. On first launch, create an account with **Kayıt Ol** (Sign up) and log in.
2. Register a client from **Danışan İşlemleri → Yeni Danışan Girişi** (Client operations → New client) in the left menu.
3. Prepare a meal-by-meal diet program under **Tanı ve Tedaviler** (Diagnosis and treatment) and print it if you like.
4. Enter the payments you receive under **Muhasebe İşlemleri** (Accounting).
5. **Anasayfa** (Home) shows a summary of the day and the appointment schedule.

### Features
- **Login and registration:** passwords are stored as one-way PBKDF2 hashes, with a "remember me" option
- **Dashboard:** planned, arrived and expected client counts and quick action cards
- **Client records:** contact details, preliminary diagnosis, diagnosis, medical notes, start and target weight
- **Diet programs:** meal and calorie plans for breakfast, snacks, lunch and dinner, with printing
- **Templates:** save the plans you use often and reuse them
- **Appointments:** daily client schedule, export to CSV (a table that opens in Excel)
- **Accounting:** payment records, date filter, account summary and CSV export
- **Settings:** language, system name, default dietitian, session time, password change, database backup and restore
- **Audit log:** important actions are recorded so they can be checked later

### Tech stack
| Technology | Used for |
|---|---|
| **Python 3** | The program itself |
| **Tkinter** | Windows and forms |
| **SQLite** | The database |
| **Pillow** | Images |

### Database
You do not need to install a separate database program. On first launch the app creates a single file named `diet_database.db` in its own folder and keeps everything there.

| Table | Contents |
|---|---|
| `users` | User name, email, password hash |
| `danisanlar` | Clients: details, diagnosis, weights, status |
| `randevular` | Appointments |
| `diyet_programlari` | Meal-by-meal diet programs and calories |
| `diyet_sablonlari` | Diet templates |
| `odemeler`, `muhasebe` | Payments and accounting records |
| `gunluk_cizelge` | Daily client schedule |
| `audit_log` | Audit log |

> `diet_database.db` and `remember.json` are not uploaded to GitHub. Do not add real client data to the repository.

### Installation
**1. Download the project.** Either way works:

- **Easy way:** press the green **Code** button at the top of this page, choose **Download ZIP** and extract the file.
- **With Git:**
  ```bash
  git clone https://github.com/MertCanTIRIK/diyet-danisan-takip-programi.git
  cd diyet-danisan-takip-programi
  ```

**2. Install Python.** Get Python 3.10 or newer from [python.org](https://www.python.org/downloads/). On Windows, tick **"Add python.exe to PATH"** in the installer, otherwise the commands will not work.

**3. Open a command window in the project folder.** On Windows, type `cmd` in the folder's address bar and press Enter.

**4. Install the required package:**
```bash
pip install -r requirements.txt
```

**5. Run it:**
```bash
python uygulama.py
```

**6. Create an account** with the **Kayıt Ol** button on the login screen.

### Common problems
| Problem | Solution |
|---|---|
| Clicking a menu label on the left does nothing | Click the empty area next to the text. |
| `No module named PIL` | Run the command in step 4. |
| `No module named tkinter` on Linux | `sudo apt install python3-tk` |
| I want to start from scratch | Close the program and delete `diet_database.db`. All records will be lost. |

### Customizing
- **System name and dietitian:** **Sistem Ayarları** (Settings) inside the program; stored in `settings.json`.
- **New client field:** add a column to the `danisanlar` table and the same field to the `show_client_operations` form.
- **Ready-made plans:** the **Şablonlar** (Templates) page.
- **Colors:** color codes such as `#2c3e50` and `#3498db` in `uygulama.py`.

---

**Geliştirici / Developer:** Mert Can Tırık

Tüm hakları saklıdır. Bu depo portföy amacıyla paylaşılmıştır. / All rights reserved. Shared for portfolio purposes.
