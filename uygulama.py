import tkinter as tk 
from tkinter import ttk, messagebox, scrolledtext
from datetime import datetime, date
import json
import os
import sqlite3
from sqlite3 import Error
from PIL import Image, ImageTk
import calendar
import hashlib

import hmac

SIFRE_TEKRAR = 200_000  # Şifre özetinin kaç kez hesaplanacağı (yükseldikçe kırmak zorlaşır)


# Şifreyi rastgele tuz ile özetler (PBKDF2). Aynı şifreler bile farklı özet üretir.
def hash_password(plain_password: str) -> str:
    tuz = os.urandom(16)
    ozet = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), tuz, SIFRE_TEKRAR)
    return f"pbkdf2${SIFRE_TEKRAR}${tuz.hex()}${ozet.hex()}"


# Girilen şifre kayıtlı özetle eşleşiyor mu? Eski sürümün tuzsuz SHA-256 kayıtlarını da tanır.
def verify_password(plain_password: str, stored_hash: str) -> bool:
    if not stored_hash:
        return False
    if stored_hash.startswith("pbkdf2$"):
        _, tekrar, tuz, ozet = stored_hash.split("$")
        yeni = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), bytes.fromhex(tuz), int(tekrar))
        return hmac.compare_digest(yeni.hex(), ozet)
    eski = hashlib.sha256(plain_password.encode("utf-8")).hexdigest()
    return hmac.compare_digest(eski, stored_hash)

# Veritabanı bağlantısı (giriş/kayıt için kullanılacak)
def get_db_connection():
    try:
        conn = sqlite3.connect(
            "diet_database.db",
            detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
        )
        # Güvenilirlik: yabancı anahtarları aktif et ve satır erişimini kolaylaştır
        conn.execute("PRAGMA foreign_keys = ON")
        conn.row_factory = sqlite3.Row
        create_users_table(conn)
        return conn
    except Error:
        return None

def create_users_table(conn):
    try:
        cursor = conn.cursor()
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (  
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        ''')
        conn.commit()
    except Exception:
        pass

def register_user(email: str, username: str, password: str) -> tuple[bool, str]:
    if not email or not username or not password:
        return False, "Lütfen tüm alanları doldurun."
    conn = get_db_connection()
    if conn is None:
        return False, "Veritabanı bağlantı hatası."
    try:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (email, username, password_hash) VALUES (?, ?, ?)",
            (email.strip(), username.strip(), hash_password(password.strip()))
        )
        conn.commit()
        return True, "Kayıt başarılı. Giriş yapabilirsiniz."
    except sqlite3.IntegrityError as e:
        if "users.email" in str(e):
            return False, "Bu e-posta zaten kayıtlı."
        if "users.username" in str(e):
            return False, "Bu kullanıcı adı zaten alınmış."
        return False, "Kayıt başarısız."
    except Exception:
        return False, "Kayıt sırasında bir hata oluştu."
    finally:
        conn.close()

def authenticate_user(username: str, password: str) -> tuple[bool, str]:
    if not username or not password:
        return False, "Lütfen kullanıcı adı ve şifre girin."
    conn = get_db_connection()
    if conn is None:
        return False, "Veritabanı bağlantı hatası."
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash FROM users WHERE username = ?", (username.strip(),))
        row = cursor.fetchone()
        if not row:
            return False, "Kullanıcı bulunamadı."
        stored_hash = row[0]
        if verify_password(password.strip(), stored_hash):
            # Eski yöntemle saklanmış şifreyi girişte yeni yönteme geçir
            if not stored_hash.startswith("pbkdf2$"):
                cursor.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                               (hash_password(password.strip()), username.strip()))
                conn.commit()
            return True, "Giriş başarılı"
        return False, "Şifre hatalı."
    except Exception:
        return False, "Giriş sırasında bir hata oluştu."
    finally:
        conn.close()

class LoginWindow:
    def __init__(self, root: tk.Tk, on_success_callback):
        self.root = root
        self.on_success_callback = on_success_callback
        self.root.title("DİYETASİST - Giriş")
        self.root.geometry("1200x800")
        self.root.configure(bg="#f5f5f5")
        self.build_ui()

    def build_ui(self):
        # Ana container
        main_container = tk.Frame(self.root, bg="#f5f5f5")
        main_container.pack(fill=tk.BOTH, expand=True)
        
        # Sol sidebar (koyu gri)
        sidebar = tk.Frame(main_container, bg="#2c3e50", width=300)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)
        
        # Sidebar içeriği
        logo_frame = tk.Frame(sidebar, bg="#2c3e50")
        logo_frame.pack(fill=tk.X, padx=20, pady=30)
        
        # Logo ve başlık
        logo_label = tk.Label(logo_frame, text="DİYETASİST", 
                             font=("Arial", 24, "bold"), 
                             bg="#2c3e50", fg="white")
        logo_label.pack()
        
        subtitle_label = tk.Label(logo_frame, text="Diyetisyen Yönetim Sistemi", 
                                 font=("Arial", 12), 
                                 bg="#2c3e50", fg="#bdc3c7")
        subtitle_label.pack(pady=(5, 0))
        
        # Sağ taraf - ana içerik alanı
        content_area = tk.Frame(main_container, bg="white")
        content_area.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Header bar (mavi)
        header = tk.Frame(content_area, bg="#3498db", height=60)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        
        # Header içeriği
        header_content = tk.Frame(header, bg="#3498db")
        header_content.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Hamburger menu (simge)
        menu_btn = tk.Button(header_content, text="☰", 
                           font=("Arial", 16), 
                           bg="#2980b9", fg="white", 
                           relief=tk.FLAT, bd=0,
                           width=3, height=1)
        menu_btn.pack(side=tk.LEFT)
        
        # Breadcrumb
        breadcrumb = tk.Label(header_content, text="HKYS > Giriş", 
                            font=("Arial", 12), 
                            bg="#3498db", fg="white")
        breadcrumb.pack(side=tk.RIGHT)
        
        # Ana içerik
        main_content = tk.Frame(content_area, bg="white")
        main_content.pack(fill=tk.BOTH, expand=True, padx=40, pady=40)
        
        # Giriş kartı
        login_card = tk.Frame(main_content, bg="white", relief=tk.RAISED, bd=1)
        login_card.pack(expand=True)
        
        # Kart başlığı
        card_header = tk.Frame(login_card, bg="#f8f9fa", height=60)
        card_header.pack(fill=tk.X)
        card_header.pack_propagate(False)
        
        title_label = tk.Label(card_header, text="Sisteme Giriş", 
                              font=("Arial", 18, "bold"), 
                              bg="#f8f9fa", fg="#2c3e50")
        title_label.pack(pady=15)
        
        # Form alanı
        form_frame = tk.Frame(login_card, bg="white")
        form_frame.pack(fill=tk.BOTH, expand=True, padx=40, pady=30)
        
        # Kullanıcı adı
        username_label = tk.Label(form_frame, text="Kullanıcı Adı", 
                                 font=("Arial", 12, "bold"), 
                                 bg="white", fg="#2c3e50", anchor="w")
        username_label.pack(fill=tk.X, pady=(0, 5))
        
        self.login_username = tk.Entry(form_frame, font=("Arial", 12), 
                                      relief=tk.FLAT, bd=1, 
                                      highlightthickness=1,
                                      highlightcolor="#3498db")
        self.login_username.pack(fill=tk.X, pady=(0, 20), ipady=8)
        
        # Şifre
        password_label = tk.Label(form_frame, text="Şifre", 
                                 font=("Arial", 12, "bold"), 
                                 bg="white", fg="#2c3e50", anchor="w")
        password_label.pack(fill=tk.X, pady=(0, 5))
        
        self.login_password = tk.Entry(form_frame, show="*", font=("Arial", 12), 
                                      relief=tk.FLAT, bd=1,
                                      highlightthickness=1,
                                      highlightcolor="#3498db")
        self.login_password.pack(fill=tk.X, pady=(0, 20), ipady=8)
        
        # Kaydedilmiş kullanıcı adını yükle
        try:
            remember_path = os.path.join(os.path.dirname(__file__), "remember.json")
            if os.path.exists(remember_path):
                with open(remember_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    saved_username = data.get("username", "")
                    if saved_username:
                        self.login_username.insert(0, saved_username)
                        self.remember_var = tk.BooleanVar(value=True)
                    else:
                        self.remember_var = tk.BooleanVar(value=False)
            else:
                self.remember_var = tk.BooleanVar(value=False)
        except Exception:
            self.remember_var = tk.BooleanVar(value=False)

        # Beni hatırla
        remember_frame = tk.Frame(form_frame, bg="white")
        remember_frame.pack(fill=tk.X, pady=(0, 20))
        
        remember_cb = tk.Checkbutton(remember_frame, text="Beni hatırla", 
                                   font=("Arial", 11), 
                                   bg="white", fg="#2c3e50", 
                                   variable=self.remember_var,
                                   anchor="w")
        remember_cb.pack(side=tk.LEFT)
        
        # Giriş butonu
        login_btn = tk.Button(form_frame, text="GİRİŞ YAP", 
                            font=("Arial", 12, "bold"), 
                            bg="#3498db", fg="white", 
                            relief=tk.FLAT, bd=0,
                            command=self.handle_login,
                            height=2)
        login_btn.pack(fill=tk.X, pady=(0, 20))
        
        # Kayıt ol linki
        register_frame = tk.Frame(form_frame, bg="white")
        register_frame.pack(fill=tk.X)
        
        register_label = tk.Label(register_frame, text="Hesabınız yok mu? ", 
                                 font=("Arial", 11), 
                                 bg="white", fg="#7f8c8d")
        register_label.pack(side=tk.LEFT)
        
        register_link = tk.Button(register_frame, text="Kayıt Ol", 
                                font=("Arial", 11, "bold"), 
                                bg="white", fg="#3498db", 
                                relief=tk.FLAT, bd=0,
                                command=self.show_register)
        register_link.pack(side=tk.LEFT)
        
        # Footer
        footer = tk.Frame(content_area, bg="#f8f9fa", height=40)
        footer.pack(fill=tk.X, side=tk.BOTTOM)
        
        footer_text = tk.Label(footer, text="DiyetAsist Yönetim Merkezi | Copyright © 2024 DiyetAsist", 
                              font=("Arial", 10), 
                              bg="#f8f9fa", fg="#7f8c8d")
        footer_text.pack(pady=10)
        
        # Kayıt ol penceresi (başlangıçta gizli)
        self.register_window = None

    def show_register(self):
        """Kayıt ol penceresini gösterir"""
        if self.register_window is None or not self.register_window.winfo_exists():
            self.register_window = tk.Toplevel(self.root)
            self.register_window.title("Kayıt Ol - DİYETASİST")
            self.register_window.geometry("500x600")
            self.register_window.configure(bg="white")
            self.register_window.resizable(False, False)
            
            # Kayıt formu
            register_frame = tk.Frame(self.register_window, bg="white")
            register_frame.pack(fill=tk.BOTH, expand=True, padx=40, pady=40)
            
            # Başlık
            title_label = tk.Label(register_frame, text="Yeni Hesap Oluştur", 
                                  font=("Arial", 18, "bold"), 
                                  bg="white", fg="#2c3e50")
            title_label.pack(pady=(0, 30))
            
            # E-posta
            email_label = tk.Label(register_frame, text="E-Posta", 
                                  font=("Arial", 12, "bold"), 
                                  bg="white", fg="#2c3e50", anchor="w")
            email_label.pack(fill=tk.X, pady=(0, 5))
            
            self.reg_email = tk.Entry(register_frame, font=("Arial", 12), 
                                     relief=tk.FLAT, bd=1, 
                                     highlightthickness=1,
                                     highlightcolor="#3498db")
            self.reg_email.pack(fill=tk.X, pady=(0, 20), ipady=8)
            
            # Kullanıcı adı
            username_label = tk.Label(register_frame, text="Kullanıcı Adı", 
                                     font=("Arial", 12, "bold"), 
                                     bg="white", fg="#2c3e50", anchor="w")
            username_label.pack(fill=tk.X, pady=(0, 5))
            
            self.reg_username = tk.Entry(register_frame, font=("Arial", 12), 
                                        relief=tk.FLAT, bd=1, 
                                        highlightthickness=1,
                                        highlightcolor="#3498db")
            self.reg_username.pack(fill=tk.X, pady=(0, 20), ipady=8)
            
            # Şifre
            password_label = tk.Label(register_frame, text="Şifre", 
                                     font=("Arial", 12, "bold"), 
                                     bg="white", fg="#2c3e50", anchor="w")
            password_label.pack(fill=tk.X, pady=(0, 5))
            
            self.reg_password = tk.Entry(register_frame, show="*", font=("Arial", 12), 
                                        relief=tk.FLAT, bd=1,
                                        highlightthickness=1,
                                        highlightcolor="#3498db")
            self.reg_password.pack(fill=tk.X, pady=(0, 30), ipady=8)
            
            # Kayıt ol butonu
            reg_btn = tk.Button(register_frame, text="KAYIT OL", 
                              font=("Arial", 12, "bold"), 
                              bg="#27ae60", fg="white", 
                              relief=tk.FLAT, bd=0,
                              command=self.handle_register,
                              height=2)
            reg_btn.pack(fill=tk.X, pady=(0, 20))
            
            # İptal butonu
            cancel_btn = tk.Button(register_frame, text="İptal", 
                                 font=("Arial", 12), 
                                 bg="#95a5a6", fg="white", 
                                 relief=tk.FLAT, bd=0,
                                 command=self.register_window.destroy,
                                 height=2)
            cancel_btn.pack(fill=tk.X)
            
            # Pencereyi ortala
            self.register_window.transient(self.root)
            self.register_window.grab_set()
            
            # Pencereyi ekranın ortasına yerleştir
            self.register_window.update_idletasks()
            x = (self.register_window.winfo_screenwidth() // 2) - (500 // 2)
            y = (self.register_window.winfo_screenheight() // 2) - (600 // 2)
            self.register_window.geometry(f"500x600+{x}+{y}")

    def handle_register(self):
        email = self.reg_email.get().strip()
        username = self.reg_username.get().strip()
        password = self.reg_password.get().strip()
        success, msg = register_user(email, username, password)
        if success:
            messagebox.showinfo("Başarılı", msg)
            self.reg_password.delete(0, tk.END)
        else:
            messagebox.showerror("Hata", msg)

    def handle_login(self):
        username = self.login_username.get().strip()
        password = self.login_password.get().strip()
        success, msg = authenticate_user(username, password)
        if success:
            # Beni hatırla kaydet/sil
            try:
                remember_path = os.path.join(os.path.dirname(__file__), "remember.json")
                if self.remember_var.get() and username:
                    with open(remember_path, "w", encoding="utf-8") as f:
                        json.dump({"username": username}, f)
                else:
                    if os.path.exists(remember_path):
                        os.remove(remember_path)
            except Exception:
                pass
            # Ana uygulamayı başlat
            for child in list(self.root.children.values()):
                child.destroy()
            self.on_success_callback(username)
        else:
            messagebox.showerror("Hata", msg)

class DietApp:
    def __init__(self, root, current_username=""):
        self.root = root
        self.current_language = self.load_language_setting()
        self.root.title("DİYETASİST")
        self.root.geometry("1024x768")
        self.root.configure(bg="#f0f2f5")
        self.current_username = current_username or "MURAT DEMİR"
        self.current_user = None  # giriş yapan kullanıcının kayıtları
        self.on_logout = None  # logout sonrası çağrılacak fonksiyon (Login'e dönmek için)
        
        # Günlük çizelge verileri
        self.daily_schedule_data = []
        
        # Son temizleme tarihi (günde 1 kez temizleme için)
        self.last_cleanup_date = None
        
        # Veritabanı bağlantısı
        self.conn = self.create_connection()
        
        # Veritabanından günlük çizelge verilerini yükle
        self.load_daily_schedule_from_db()
        
        # Ana çerçeve oluşturma
        self.main_frame = tk.Frame(self.root, bg="#f0f2f5")
        self.main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Sol menü ve sağ içerik bölümlerini oluşturma
        self.create_left_menu()
        self.create_content_frame()
        
        # Varsayılan olarak anasayfayı göster
        self.show_home_page()
    
    def create_connection(self):
        """SQLite veritabanı bağlantısı oluşturur"""
        conn = None
        try:
            import os
            db_file = os.path.join(os.path.dirname(__file__), "diet_database.db")
            conn = sqlite3.connect(
                db_file,
                detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
            )
            # Güvenilirlik: yabancı anahtarları aktif et ve satır erişimini kolaylaştır
            conn.execute("PRAGMA foreign_keys = ON")
            conn.row_factory = sqlite3.Row
            self.create_tables(conn)
            # giriş yapan kullanıcı bilgilerini getir
            try:
                cur = conn.cursor()
                cur.execute("SELECT id, email, username, created_at FROM users WHERE username = ?", (self.current_username,))
                self.current_user = cur.fetchone()
            except Exception:
                self.current_user = None
            return conn
        except Error as e:
            messagebox.showerror("Veritabanı Hatası", f"Veritabanı bağlantı hatası: {e}")
        return conn

    # -------------------------------------------------
    # Ortak yardımcılar: kaydırılabilir alan ve ekle işlemi
    # -------------------------------------------------
    def _bind_mousewheel(self, target_widget, canvas):
        """Mouse tekerleği ile dikey kaydırmayı aktif eder (Windows)."""
        def _on_mousewheel(event):
            try:
                canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
            except Exception:
                pass
        
        def _on_arrow_up(event):
            try:
                canvas.yview_scroll(-1, "units")
            except Exception:
                pass
                
        def _on_arrow_down(event):
            try:
                canvas.yview_scroll(1, "units")
            except Exception:
                pass
                
        def _on_page_up(event):
            try:
                canvas.yview_scroll(-5, "units")
            except Exception:
                pass
                
        def _on_page_down(event):
            try:
                canvas.yview_scroll(5, "units")
            except Exception:
                pass
                
        # Mouse tekerleği bağlantısı
        target_widget.bind("<Enter>", lambda e: target_widget.bind_all("<MouseWheel>", _on_mousewheel))
        target_widget.bind("<Leave>", lambda e: target_widget.unbind_all("<MouseWheel>"))
        
        # Klavye tuşları bağlantısı
        target_widget.bind("<Enter>", lambda e: target_widget.bind_all("<Up>", _on_arrow_up), add="+")
        target_widget.bind("<Leave>", lambda e: target_widget.unbind_all("<Up>"), add="+")
        target_widget.bind("<Enter>", lambda e: target_widget.bind_all("<Down>", _on_arrow_down), add="+")
        target_widget.bind("<Leave>", lambda e: target_widget.unbind_all("<Down>"), add="+")
        target_widget.bind("<Enter>", lambda e: target_widget.bind_all("<Prior>", _on_page_up), add="+")
        target_widget.bind("<Leave>", lambda e: target_widget.unbind_all("<Prior>"), add="+")
        target_widget.bind("<Enter>", lambda e: target_widget.bind_all("<Next>", _on_page_down), add="+")
        target_widget.bind("<Leave>", lambda e: target_widget.unbind_all("<Next>"), add="+")

    def create_scrollable_container(self, parent):
        """Dikey kaydırılabilir bir konteyner döndürür: (outer_frame, inner_frame)."""
        outer = tk.Frame(parent, bg="#f0f2f5")
        canvas = tk.Canvas(outer, bg="#f0f2f5", highlightthickness=0)
        vbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg="#f0f2f5")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        window_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        # İç çerçevenin genişliğini kanvas genişliğine sabitle (sağa doğru tam genişlik)
        canvas.bind("<Configure>", lambda e, wid=window_id: canvas.itemconfigure(wid, width=e.width))
        canvas.configure(yscrollcommand=vbar.set)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vbar.pack(side=tk.RIGHT, fill=tk.Y)
        self._bind_mousewheel(inner, canvas)
        
        # Kaydırma çubuğunu görünür yap
        vbar.lift()
        
        return outer, inner

    def open_patient_profile_from_row(self, patient_row):
        """Liste satırından gelen tuple'dan hasta ID'sini bulup profili açar."""
        try:
            patient_id = patient_row[0]
            if not patient_id or str(patient_id).strip() == "-":
                # ID yoksa isimden bulmayı dene
                first_name = patient_row[1]
                last_name = patient_row[2] if len(patient_row) > 2 else ""
                cursor = self.conn.cursor()
                cursor.execute('SELECT id FROM danisanlar WHERE ad=? AND soyad=? ORDER BY id DESC LIMIT 1',
                               (first_name, last_name))
                row = cursor.fetchone()
                if row:
                    patient_id = row[0]
            if patient_id:
                self.show_patient_profile(patient_id)
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta profili açma hatası: {e}")

    def add_text_line(self, text_widget, template=None):
        """Metin alanının sonuna hızlıca satır ekler."""
        try:
            if not template:
                template = "- "
            if text_widget and text_widget.winfo_exists():
                current = text_widget.get("1.0", tk.END)
                if not current.endswith("\n\n"):
                    if not current.endswith("\n"):
                        text_widget.insert(tk.END, "\n")
                text_widget.insert(tk.END, template)
                text_widget.focus_set()
                text_widget.see(tk.END)
        except Exception as e:
            messagebox.showerror("Hata", f"Metin ekleme hatası: {e}")
    
    def create_tables(self, conn):
        """Gerekli tabloları oluşturur"""
        try:
            cursor = conn.cursor()
            
            # Danışanlar tablosu - fotoğraftaki alanlara göre güncellendi
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS danisanlar (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ad TEXT NOT NULL,
                soyad TEXT NOT NULL,
                telefon TEXT,
                tc_no TEXT,
                cinsiyet TEXT,
                dogum_tarihi TEXT,
                diyetisyen TEXT,
                on_tani TEXT,
                tam_tani TEXT,
                baslangic_kilo REAL,
                hedef_kilo REAL,
                mens_donemi TEXT,
                medikal_bilgiler TEXT,
                anamnez TEXT,
                kayit_tarihi TEXT,
                durum TEXT DEFAULT 'aktif'
            )
            ''')

            # Migrasyon: Eski sürümden kalan SMS sütunlarını kaldır
            try:
                cursor.execute("PRAGMA table_info(danisanlar)")
                cols = [r[1] for r in cursor.fetchall()]
                if 'sms_randevu' in cols or 'sms_dogum_gunu' in cols:
                    cursor.execute("PRAGMA foreign_keys=off;")
                    cursor.execute("BEGIN TRANSACTION;")
                    cursor.execute('''
                        CREATE TABLE danisanlar_new AS
                        SELECT id, ad, soyad, telefon, tc_no, cinsiyet, dogum_tarihi, diyetisyen,
                               on_tani, tam_tani, baslangic_kilo, hedef_kilo, mens_donemi,
                               medikal_bilgiler, anamnez, kayit_tarihi, durum
                        FROM danisanlar
                    ''')
                    cursor.execute("DROP TABLE danisanlar;")
                    cursor.execute("ALTER TABLE danisanlar_new RENAME TO danisanlar;")
                    cursor.execute("COMMIT;")
                    cursor.execute("PRAGMA foreign_keys=on;")
            except Exception:
                # Migrasyon başarısız olsa bile uygulamayı durdurma
                pass
            
            # Durumu boş olan eski kayıtları 'aktif' olarak normalize et
            try:
                cursor.execute("UPDATE danisanlar SET durum='aktif' WHERE durum IS NULL OR TRIM(durum)='' ")
                conn.commit()
            except Exception:
                pass
            
            # Randevular tablosu
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS randevular (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                danisan_id INTEGER,
                tarih TEXT,
                saat TEXT,
                durum TEXT,
                notlar TEXT,
                FOREIGN KEY (danisan_id) REFERENCES danisanlar (id)
            )
            ''')
            
            # Diyet Programları tablosu
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS diyet_programlari (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                danisan_id INTEGER,
                program_tarihi TEXT,
                genel_not TEXT,
                kahvalti_programi TEXT,
                kahvalti_kalori INTEGER,
                ara_ogun_programi TEXT,
                ara_ogun_kalori INTEGER,
                ogle_programi TEXT,
                ogle_kalori INTEGER DEFAULT 0,
                aksam_programi TEXT,
                aksam_kalori INTEGER DEFAULT 0,
                olusturma_tarihi TEXT,
                FOREIGN KEY (danisan_id) REFERENCES danisanlar (id)
            )
            ''')

            
            
            # Muhasebe - Ödemeler tablosu
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS odemeler (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                danisan_id INTEGER,
                ad_soyad TEXT NOT NULL,
                tarih TEXT NOT NULL,
                saat TEXT NOT NULL,
                aciklama TEXT,
                tutar REAL NOT NULL,
                olusturma_tarihi TEXT,
                FOREIGN KEY (danisan_id) REFERENCES danisanlar (id)
            )
            ''')
            

            # Kullanıcılar tablosu (ek güvenlik için burada da garanti altına al)
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            ''')
            
            # Diyet şablonları tablosu
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS diyet_sablonlari (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sablon_adi TEXT NOT NULL,
                aciklama TEXT,
                kalori INTEGER,
                olusturma_tarihi TEXT DEFAULT CURRENT_TIMESTAMP
            )
            ''')
            
            # Günlük çizelge tablosu
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS gunluk_cizelge (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                danisan_adi TEXT NOT NULL,
                diyetisyen TEXT NOT NULL,
                tarih_saat TEXT NOT NULL,
                durum TEXT DEFAULT 'Bekleniyor',
                olusturma_tarihi TEXT DEFAULT CURRENT_TIMESTAMP
            )
            ''')
            
            # Audit log tablosu (işlem günlüğü)
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event TEXT NOT NULL,
                details TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            ''')

            # Muhasebe tablosu ("Verileri sıfırla" işlemi bu tabloyu da temizler)
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS muhasebe (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                islem_tipi TEXT,
                danisan_id INTEGER,
                danisan_adi TEXT,
                tarih TEXT,
                tutar REAL,
                aciklama TEXT,
                olusturma_tarihi TEXT DEFAULT CURRENT_TIMESTAMP
            )
            ''')

            # Kalori sütunu yoksa ekle
            try:
                cursor.execute("ALTER TABLE diyet_sablonlari ADD COLUMN kalori INTEGER")
                conn.commit()
            except:
                pass  # Sütun zaten varsa hata verme
            
            # Danışanları silme - veri kalıcılığı için kaldırıldı
            
            # Diyet şablonlarını silme - veri kalıcılığı için kaldırıldı
            
            # Muhasebe veritabanını sıfırlama - veri kalıcılığı için kaldırıldı
            
        except Error as e:
            messagebox.showerror("Veritabanı Hatası", f"Tablo oluşturma hatası: {e}")
    
    def create_left_menu(self):
        """Sol menü panelini oluşturur"""
        # Sol menü çerçevesi
        self.left_menu = tk.Frame(self.main_frame, width=250, bg="#2c3e50")
        self.left_menu.pack(side=tk.LEFT, fill=tk.Y)
        self.left_menu.pack_propagate(False)  # Boyutu sabit tut
        
        # Logo ve başlık - Daha şık görünüm
        logo_frame = tk.Frame(self.left_menu, bg="#2c3e50", height=80)
        logo_frame.pack(fill=tk.X)
        logo_frame.pack_propagate(False)
        
        # Logo ikonu (feather simgesi)
        icon_label = tk.Label(logo_frame, text="🪶", font=("Arial", 20), 
                             bg="#2c3e50", fg="white")
        icon_label.pack(side=tk.LEFT, padx=15, pady=20)
        
        logo_label = tk.Label(logo_frame, text="DİYETASİST", font=("Arial", 20, "bold"), 
                             bg="#2c3e50", fg="white")
        logo_label.pack(side=tk.LEFT, pady=20)
        
        # Menü öğeleri
        menu_items = [
            ("Anasayfa", self.show_home_page),
              ("Danışan İşlemleri", None),  # Özel: sol menüde aşağı açılır
              ("Tanı ve Tedaviler", None),  # Özel: sol menüde aşağı açılır
              ("Şablonlar", self.show_templates),
            ("Muhasebe İşlemleri", self.show_accounting),
            ("Sistem Ayarları", self.show_settings)
        ]
        
        # Danışan İşlemleri alt menüsü için referans
        self.client_submenu = None
        self.plan_submenu = None
        self.client_menu_button = None
        self.plan_menu_button = None

        # Menü butonları arasında boşluk
        tk.Frame(self.left_menu, bg="#2c3e50", height=10).pack(fill=tk.X)

        for text, command in menu_items:
            menu_button = tk.Frame(self.left_menu, bg="#2c3e50")
            menu_button.pack(fill=tk.X, pady=2, padx=5)
            # Komut: Danışan İşlemleri'nde alt menüyü aç/kapat
            if text == "Danışan İşlemleri":
                self.client_menu_button = menu_button
                menu_button.bind("<Button-1>", lambda e: self.toggle_client_submenu())
            elif text == "Tanı ve Tedaviler":
                self.plan_menu_button = menu_button
                menu_button.bind("<Button-1>", lambda e: self.toggle_plan_submenu())
            else:
                menu_button.bind("<Button-1>", lambda e, cmd=command: cmd())
            
            # Menü simgeleri - Emoji kullanımı
            icons = {
                "Anasayfa": "🏠",
                "Danışan İşlemleri": "👥",
                "Tanı ve Tedaviler": "📋",
                "Şablonlar": "📄",
                "Personel İşlemleri": "👥",
                "Muhasebe İşlemleri": "🧮",
                "Sistem Ayarları": "⚙️"
            }
            
            icon_label = tk.Label(menu_button, text=icons.get(text, ""), 
                                 bg="#2c3e50", fg="white", font=("Arial", 14))
            icon_label.pack(side=tk.LEFT, padx=15, pady=15)
            
            text_label = tk.Label(menu_button, text=text, font=("Arial", 11), 
                                 bg="#2c3e50", fg="white", anchor="w")
            text_label.pack(side=tk.LEFT, fill=tk.X, padx=5, pady=15)
            
            # Ok işareti (alt menü olanlar için)
            if text in ["Danışan İşlemleri", "Tanı ve Tedaviler"]:
                arrow_label = tk.Label(menu_button, text="▶", 
                                     bg="#2c3e50", fg="white", font=("Arial", 10))
                arrow_label.pack(side=tk.RIGHT, padx=15, pady=15)
            
            # Gelişmiş hover efekti
            for widget in [menu_button, icon_label, text_label]:
                widget.bind("<Enter>", lambda e, btn=menu_button, lbl=text_label, ico=icon_label: 
                           [btn.configure(bg="#34495e"), 
                            lbl.configure(bg="#34495e", fg="#ffffff", font=("Arial", 11, "bold")),
                            ico.configure(bg="#34495e")])
                widget.bind("<Leave>", lambda e, btn=menu_button, lbl=text_label, ico=icon_label: 
                           [btn.configure(bg="#2c3e50"), 
                            lbl.configure(bg="#2c3e50", fg="white", font=("Arial", 11)),
                            ico.configure(bg="#2c3e50")])

            # Danışan İşlemleri alt menüsü
            if text == "Danışan İşlemleri":
                self.client_submenu = tk.Frame(self.left_menu, bg="#34495e")
                # Alt menü öğeleri: içerde label butonlar
                def add_sub(text, cmd):
                    row = tk.Frame(self.client_submenu, bg="#34495e")
                    row.pack(fill=tk.X)
                    lbl = tk.Label(row, text=text, font=("Arial", 10), bg="#34495e", fg="white", anchor="w")
                    lbl.pack(side=tk.LEFT, fill=tk.X, padx=30, pady=8)
                    lbl.bind("<Button-1>", lambda e, f=cmd: f())
                    # hover
                    lbl.bind("<Enter>", lambda e, w=row: w.configure(bg="#3d566e"))
                    lbl.bind("<Leave>", lambda e, w=row: w.configure(bg="#34495e"))
                add_sub("Yeni Danışan Girişi", self.show_client_operations)
                add_sub("Devam Eden Danışanlar", self.show_ongoing_patients)
                add_sub("Tüm Danışanlar", self.show_all_patients)
                # Başlangıçta kapalı
                self.client_submenu.pack_forget()
            elif text == "Tanı ve Tedaviler":
                self.plan_submenu = tk.Frame(self.left_menu, bg="#34495e")
                def add_plan(text, action_key):
                    row = tk.Frame(self.plan_submenu, bg="#34495e")
                    row.pack(fill=tk.X)
                    lbl = tk.Label(row, text=text, font=("Arial", 10), bg="#34495e", fg="white", anchor="w")
                    lbl.pack(side=tk.LEFT, fill=tk.X, padx=30, pady=8)
                    def do_action(evt=None, key=action_key):
                        self.plan_open_section = key
                        self.show_plans()
                    lbl.bind("<Button-1>", do_action)
                    lbl.bind("<Enter>", lambda e, w=row: w.configure(bg="#3d566e"))
                    lbl.bind("<Leave>", lambda e, w=row: w.configure(bg="#34495e"))
                add_plan("Yeni Diyet Programı", "new")
                add_plan("Mevcut Diyet Programları", "existing")
                self.plan_submenu.pack_forget()

    def toggle_client_submenu(self):
        """Sol menüde Danışan İşlemleri alt menüsünü aç/kapat"""
        if self.client_submenu is None:
            return
        if self.client_submenu.winfo_manager():
            self.client_submenu.pack_forget()
        else:
            # Ana butonun hemen altına yerleştir
            self.client_submenu.pack(fill=tk.X, after=self.client_menu_button)

    def toggle_plan_submenu(self):
        """Sol menüde Plan ve Tedaviler alt menüsünü aç/kapat"""
        if self.plan_submenu is None:
            return
        if self.plan_submenu.winfo_manager():
            self.plan_submenu.pack_forget()
        else:
            self.plan_submenu.pack(fill=tk.X, after=self.plan_menu_button)
    
    def create_content_frame(self):
        """Sağ içerik panelini oluşturur"""
        self.content_frame = tk.Frame(self.main_frame, bg="white")
        self.content_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Üst bilgi çubuğu (mavi header)
        self.header_frame = tk.Frame(self.content_frame, bg="#3498db", height=60)
        self.header_frame.pack(fill=tk.X)
        self.header_frame.pack_propagate(False)
        
        # Header içeriği
        header_content = tk.Frame(self.header_frame, bg="#3498db")
        header_content.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Hamburger menu (simge)
        menu_btn = tk.Button(header_content, text="☰", 
                           font=("Arial", 16), 
                           bg="#2980b9", fg="white", 
                           relief=tk.FLAT, bd=0,
                           width=3, height=1)
        menu_btn.pack(side=tk.LEFT)
        
        # Kullanıcı bilgisi (sağ tarafta)
        user_frame = tk.Frame(header_content, bg="#3498db")
        user_frame.pack(side=tk.RIGHT)
        
        # Kullanıcı ikonu
        user_icon = tk.Label(user_frame, text="👤", font=("Arial", 14), 
                            bg="#2980b9", fg="white")
        user_icon.pack(side=tk.LEFT, padx=(0, 5))
        
        user_label = tk.Label(user_frame, text=self.current_username, font=("Arial", 12, "bold"), 
                             bg="#3498db", fg="white")
        user_label.pack(side=tk.LEFT)
        
        
        # Profil sayfasına gitmek için tıklanabilir yap
        user_label.configure(cursor="hand2")
        user_label.bind("<Button-1>", lambda e: self.show_user_profile())
        
        # İçerik alanı
        self.page_frame = tk.Frame(self.content_frame, bg="#f0f2f5")
        self.page_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    def clear_page(self):
        """İçerik alanını temizler"""
        # Tüm mouse wheel binding'lerini kaldır (silinen widget'lardan kalan)
        try:
            self.root.unbind_all("<MouseWheel>")
        except:
            pass
        
        # Widget'ları temizle
        for widget in self.page_frame.winfo_children():
            widget.destroy()

    def show_user_profile(self):
        """Giriş yapan kullanıcının profilini gösterir"""
        self.clear_page()
        
        title_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=5)
        tk.Label(title_frame, text="Kullanıcı Profili", font=("Arial", 14, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT)
        
        sep = ttk.Separator(self.page_frame, orient="horizontal")
        sep.pack(fill=tk.X, pady=5)
        
        profile_card = tk.Frame(self.page_frame, bg="white", bd=1, relief=tk.SOLID)
        profile_card.pack(fill=tk.X, pady=10)
        
        header = tk.Label(profile_card, text="Hesap Bilgileri", font=("Arial", 11, "bold"), bg="#f0f2f5", fg="#333")
        header.pack(fill=tk.X)
        
        body = tk.Frame(profile_card, bg="white")
        body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=3)
        
        def row(parent, r, k, v):
            tk.Label(parent, text=k, bg="white", fg="#333", anchor="w").grid(row=r, column=0, sticky="ew", padx=(0,8), pady=6)
            tk.Label(parent, text=v, bg="white", fg="#333", anchor="w").grid(row=r, column=1, sticky="ew", pady=6)
        
        if self.current_user:
            user_id, email, username, created_at = self.current_user
            row(body, 0, "Kullanıcı Adı", username)
            row(body, 1, "E-Posta", email)
            row(body, 2, "Kayıt Tarihi", created_at or "-")
        else:
            row(body, 0, "Kullanıcı Adı", self.current_username)
            row(body, 1, "E-Posta", "-")
            row(body, 2, "Kayıt Tarihi", "-")
        
        # Basit aksiyonlar (şifre değiştir vs. geleceğe hazır)
        actions = tk.Frame(self.page_frame, bg="#f0f2f5")
        actions.pack(fill=tk.X)
        # Sol tarafta hesap işlemleri
        tk.Button(actions, text="Oturumu Kapat", bg="#e67e22", fg="white", relief=tk.FLAT, command=self.logout).pack(side=tk.LEFT, padx=5)
        tk.Button(actions, text="Hesabı Sil", bg="#e74c3c", fg="white", relief=tk.FLAT, command=self.delete_account).pack(side=tk.LEFT, padx=5)
        # Sağda geri dönüş
        tk.Button(actions, text="Anasayfa", bg="#95a5a6", fg="white", relief=tk.FLAT, command=self.show_home_page).pack(side=tk.RIGHT, padx=5)

    def logout(self):
        """Oturumu kapatır ve giriş ekranına döner"""
        if messagebox.askyesno("Onay", "Oturumu kapatmak istediğinize emin misiniz?"):
            # Remember dosyasını temizle ki tekrar giriş ekranı gelsin
            try:
                remember_path = os.path.join(os.path.dirname(__file__), "remember.json")
                if os.path.exists(remember_path):
                    os.remove(remember_path)
            except Exception:
                pass
            # Ana içerikleri temizle
            for child in list(self.root.children.values()):
                child.destroy()
            # Login ekranına dön
            LoginWindow(self.root, on_success_callback=self._restart_with_user)

    def _restart_with_user(self, username: str):
        """Login sonrası aynı root ile uygulamayı yeniden başlatır"""
        for child in list(self.root.children.values()):
            child.destroy()
        app = DietApp(self.root, current_username=username)

    def delete_account(self):
        """Geçerli hesabı siler ve giriş ekranına döner"""
        if not self.current_user:
            messagebox.showerror("Hata", "Kullanıcı bilgisi bulunamadı!")
            return
        user_id = self.current_user[0]
        if not messagebox.askyesno("Onay", "Hesabınızı kalıcı olarak silmek istediğinize emin misiniz?"):
            return
        try:
            cur = self.conn.cursor()
            cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self.conn.commit()
            messagebox.showinfo("Bilgi", "Hesabınız silindi.")
            self.logout()
        except Exception as e:
            messagebox.showerror("Hata", f"Hesap silme hatası: {e}")
    
    def show_home_page(self):
        """Anasayfayı gösterir"""
        self.clear_page()
        
        # Günlük temizleme kontrolü (eğer henüz yapılmadıysa)
        from datetime import date
        today = date.today()
        if self.last_cleanup_date != today:
            self.daily_cleanup_old_appointments()
            self.last_cleanup_date = today
        
        # Sayfa arka planını değiştir - Açık gri arka plan (ilk resim gibi)
        self.page_frame.configure(bg="#ecf0f1")
        
        # Mavi üst çubuk
        top_bar = tk.Frame(self.page_frame, bg="#3498db", height=8)
        top_bar.pack(fill=tk.X)
        
        # Sayfa başlığı ve breadcrumb
        title_frame = tk.Frame(self.page_frame, bg="#ecf0f1")
        title_frame.pack(fill=tk.X, pady=20, padx=20)
        
        title_label = tk.Label(title_frame, text="Anasayfa", font=("Arial", 24, "bold"), 
                              bg="#ecf0f1", fg="#2c3e50")
        title_label.pack(side=tk.LEFT)
        
        
        # Yeşil ayırıcı çizgi
        separator_frame = tk.Frame(self.page_frame, bg="#ecf0f1", height=4)
        separator_frame.pack(fill=tk.X, padx=20)
        separator = tk.Frame(separator_frame, bg="#27ae60", height=3)
        separator.pack(fill=tk.X)
        
        # İstatistik kartları
        stats_frame = tk.Frame(self.page_frame, bg="#ecf0f1")
        stats_frame.pack(fill=tk.X, pady=15, padx=20)
        
        # Planlanan Danışan kartı - Büyütülmüş ve sağa çekilmiş
        planned_frame = tk.Frame(stats_frame, bg="#16a085", width=250, height=140, relief=tk.RAISED, bd=1)
        planned_frame.pack(side=tk.LEFT, padx=(10, 15), pady=10)
        planned_frame.pack_propagate(False)
        
        # İkon ve metin yan yana
        planned_content = tk.Frame(planned_frame, bg="#16a085")
        planned_content.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        planned_icon = tk.Label(planned_content, text="🔖", font=("Arial", 28), 
                               bg="#16a085", fg="white")
        planned_icon.pack(side=tk.LEFT, padx=(0, 15))
        
        planned_text_frame = tk.Frame(planned_content, bg="#16a085")
        planned_text_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        planned_title = tk.Label(planned_text_frame, text="PLANLANAN DANIŞAN", font=("Arial", 11, "bold"), 
                                bg="#16a085", fg="white")
        planned_title.pack(anchor="e")
        
        planned_count = tk.Label(planned_text_frame, text="1", font=("Arial", 24, "bold"), 
                                bg="#16a085", fg="white")
        planned_count.pack(anchor="e")
        
        planned_info = tk.Label(planned_text_frame, text="%0 tamamlandı.", font=("Arial", 9), 
                               bg="#16a085", fg="white")
        planned_info.pack(anchor="e")
        
        # Gelen Danışan kartı - Büyütülmüş ve sağa çekilmiş
        incoming_frame = tk.Frame(stats_frame, bg="#27ae60", width=250, height=140, relief=tk.RAISED, bd=1)
        incoming_frame.pack(side=tk.LEFT, padx=(0, 15), pady=10)
        incoming_frame.pack_propagate(False)
        
        incoming_content = tk.Frame(incoming_frame, bg="#27ae60")
        incoming_content.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        incoming_icon = tk.Label(incoming_content, text="👍", font=("Arial", 28), 
                                bg="#27ae60", fg="white")
        incoming_icon.pack(side=tk.LEFT, padx=(0, 15))
        
        incoming_text_frame = tk.Frame(incoming_content, bg="#27ae60")
        incoming_text_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        incoming_title = tk.Label(incoming_text_frame, text="GELEN DANIŞAN", font=("Arial", 11, "bold"), 
                                 bg="#27ae60", fg="white")
        incoming_title.pack(anchor="e")
        
        incoming_count = tk.Label(incoming_text_frame, text="0", font=("Arial", 24, "bold"), 
                                 bg="#27ae60", fg="white")
        incoming_count.pack(anchor="e")
        
        incoming_info = tk.Label(incoming_text_frame, text="Katılım Oranı: %0", font=("Arial", 9), 
                                bg="#27ae60", fg="white")
        incoming_info.pack(anchor="e")
        
        # Beklenen Danışan kartı - Büyütülmüş ve sağa çekilmiş
        waiting_frame = tk.Frame(stats_frame, bg="#e74c3c", width=250, height=140, relief=tk.RAISED, bd=1)
        waiting_frame.pack(side=tk.LEFT, padx=(0, 15), pady=10)
        waiting_frame.pack_propagate(False)
        
        waiting_content = tk.Frame(waiting_frame, bg="#e74c3c")
        waiting_content.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        waiting_icon = tk.Label(waiting_content, text="👎", font=("Arial", 28), 
                               bg="#e74c3c", fg="white")
        waiting_icon.pack(side=tk.LEFT, padx=(0, 15))
        
        waiting_text_frame = tk.Frame(waiting_content, bg="#e74c3c")
        waiting_text_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        waiting_title = tk.Label(waiting_text_frame, text="BEKLENEN DANIŞAN", font=("Arial", 11, "bold"), 
                                bg="#e74c3c", fg="white")
        waiting_title.pack(anchor="e")
        
        waiting_count = tk.Label(waiting_text_frame, text="1", font=("Arial", 24, "bold"), 
                                bg="#e74c3c", fg="white")
        waiting_count.pack(anchor="e")
        
        waiting_info = tk.Label(waiting_text_frame, text="%100 bekleniyor.", font=("Arial", 9), 
                               bg="#e74c3c", fg="white")
        waiting_info.pack(anchor="e")
        
        # Danışan Profili kartı - Büyütülmüş ve sağa çekilmiş
        profile_frame = tk.Frame(stats_frame, width=250, height=140, relief=tk.RAISED, bd=1)
        profile_frame.pack(side=tk.LEFT, padx=(0, 10), pady=10)
        profile_frame.pack_propagate(False)
        
        # Sol kısım - koyu turuncu
        profile_left = tk.Frame(profile_frame, bg="#d35400", width=70)
        profile_left.pack(side=tk.LEFT, fill=tk.Y)
        profile_left.pack_propagate(False)
        
        profile_icon = tk.Label(profile_left, text="📅", font=("Arial", 28), 
                               bg="#d35400", fg="white")
        profile_icon.pack(expand=True)
        
        # Sağ kısım - açık turuncu
        profile_right = tk.Frame(profile_frame, bg="#f39c12")
        profile_right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        profile_title = tk.Label(profile_right, text="DANIŞAN PROFİLİ", font=("Arial", 11, "bold"), 
                                bg="#f39c12", fg="white")
        profile_title.pack(pady=(25, 15))
        
        profile_button = tk.Button(profile_right, text="Profile Git", font=("Arial", 10, "bold"), 
                                  bg="white", fg="#f39c12", relief=tk.FLAT, bd=0,
                                  width=14, height=1)
        profile_button.pack()
        
        # Ayırıcı çizgi - İstatistik kartları ve ana içerik arası
        separator_frame2 = tk.Frame(self.page_frame, bg="#ecf0f1", height=2)
        separator_frame2.pack(fill=tk.X, padx=20, pady=10)
        separator2 = tk.Frame(separator_frame2, bg="#bdc3c7", height=1)
        separator2.pack(fill=tk.X)
        
        # Ana içerik alanı - Sol ve sağ bölümler
        main_content_frame = tk.Frame(self.page_frame, bg="#ecf0f1")
        main_content_frame.pack(fill=tk.BOTH, expand=True, pady=15, padx=20)
        
        # Sol bölüm - İşlemler (ince çizgiye kadar genişletilmiş)
        left_content_frame = tk.Frame(main_content_frame, bg="white", width=600)
        left_content_frame.pack(side=tk.LEFT, fill=tk.Y, expand=False, padx=(0, 5))
        left_content_frame.pack_propagate(False)
        
        # İşlemler bölümü
        operations_frame = tk.Frame(left_content_frame, bg="white")
        operations_frame.pack(fill=tk.X, pady=(0, 15))
        
        operations_label = tk.Label(operations_frame, text="İşlemler", font=("Arial", 16, "bold"), 
                                   bg="white", fg="#2c3e50")
        operations_label.pack(anchor="w", pady=(0, 10))
        
        # Turuncu ayırıcı çizgi
        orange_separator = tk.Frame(operations_frame, bg="#e67e22", height=3)
        orange_separator.pack(fill=tk.X, pady=(0, 15))
        
        # İşlem butonları - 2x2 Grid
        buttons_frame = tk.Frame(operations_frame, bg="white")
        buttons_frame.pack(fill=tk.X)
        
        # İlk satır - 2x2 Grid (sağa oranlanmış)
        first_row_frame = tk.Frame(buttons_frame, bg="white")
        first_row_frame.pack(fill=tk.X, pady=(0, 15), padx=(50, 0))
        
        # Yeni Kayıt butonu
        new_record_frame = tk.Frame(first_row_frame, bg="white", width=250, height=130, relief=tk.RAISED, bd=2)
        new_record_frame.pack(side=tk.LEFT, padx=(0, 15))
        new_record_frame.pack_propagate(False)
        
        # Tüm frame'i tıklanabilir yap
        def on_new_record_click(event):
            self.show_client_operations()
        
        new_record_frame.bind("<Button-1>", on_new_record_click)
        new_record_frame.configure(cursor="hand2")
        
        # Emoji üstte, yazı altta
        new_record_button = tk.Button(new_record_frame, text="📖", font=("Arial", 28), 
                                     bg="white", relief=tk.FLAT, bd=0, width=3, height=1, 
                                     command=self.show_client_operations)
        new_record_button.pack(pady=(20, 5))
        
        new_record_label = tk.Label(new_record_frame, text="Yeni Kayıt", 
                                   bg="white", fg="#2c3e50", font=("Arial", 11, "bold"))
        new_record_label.pack()
        
        # Butonun tüm alanının tıklanabilir olması için etiket ve butona da tıklama olayı ekle
        new_record_button.bind("<Button-1>", on_new_record_click)
        new_record_label.bind("<Button-1>", on_new_record_click)
        new_record_label.configure(cursor="hand2")
        
        # Gelen Danışanlar butonu
        incoming_clients_frame = tk.Frame(first_row_frame, bg="white", width=250, height=130, relief=tk.RAISED, bd=2)
        incoming_clients_frame.pack(side=tk.LEFT, padx=(0, 15))
        incoming_clients_frame.pack_propagate(False)
        
        # Tüm frame'i tıklanabilir yap
        def on_incoming_clients_click(event):
            # Gelen Danışanlar ekranına git
            pass
        
        incoming_clients_frame.bind("<Button-1>", on_incoming_clients_click)
        incoming_clients_frame.configure(cursor="hand2")
        
        # Emoji üstte, yazı altta, rozet sağ üstte
        incoming_clients_button = tk.Button(incoming_clients_frame, text="📖", font=("Arial", 28), 
                                          bg="white", relief=tk.FLAT, bd=0, width=3, height=1)
        incoming_clients_button.pack(pady=(20, 5))
        
        # Rozet sağ üst köşede
        badge = tk.Label(incoming_clients_frame, text="0", font=("Arial", 9, "bold"), 
                        bg="#27ae60", fg="white", width=3, height=1)
        badge.place(x=210, y=10)  # Sağ üst köşe (genişletilmiş buton için)
        
        incoming_clients_label = tk.Label(incoming_clients_frame, text="Gelen Danışanlar", 
                                        bg="white", fg="#2c3e50", font=("Arial", 11, "bold"))
        incoming_clients_label.pack()
        
        # Butonun tüm alanının tıklanabilir olması için tüm bileşenlere tıklama olayı ekle
        incoming_clients_button.bind("<Button-1>", on_incoming_clients_click)
        incoming_clients_label.bind("<Button-1>", on_incoming_clients_click)
        badge.bind("<Button-1>", on_incoming_clients_click)
        
        # Cursor'ı el işaretine çevir
        incoming_clients_button.configure(cursor="hand2")
        incoming_clients_label.configure(cursor="hand2")
        badge.configure(cursor="hand2")
        
        # İkinci satır - 2x2 Grid (sağa oranlanmış)
        second_row_frame = tk.Frame(buttons_frame, bg="white")
        second_row_frame.pack(fill=tk.X, padx=(50, 0))
        
        # Muhasebe butonu
        accounting_frame = tk.Frame(second_row_frame, bg="white", width=250, height=130, relief=tk.RAISED, bd=2)
        accounting_frame.pack(side=tk.LEFT, padx=(0, 15))
        accounting_frame.pack_propagate(False)
        
        # Tüm frame'i tıklanabilir yap
        def on_accounting_click(event):
            self.show_accounting()
        
        accounting_frame.bind("<Button-1>", on_accounting_click)
        accounting_frame.configure(cursor="hand2")
        
        # Emoji üstte, yazı altta
        accounting_button = tk.Button(accounting_frame, text="💰", font=("Arial", 28), 
                                    bg="white", relief=tk.FLAT, bd=0, width=3, height=1,
                                    command=self.show_accounting)
        accounting_button.pack(pady=(20, 5))
        
        accounting_label = tk.Label(accounting_frame, text="Muhasebe", 
                                  bg="white", fg="#2c3e50", font=("Arial", 11, "bold"))
        accounting_label.pack()
        
        # Butonun tüm alanının tıklanabilir olması için tüm bileşenlere tıklama olayı ekle
        accounting_button.bind("<Button-1>", on_accounting_click)
        accounting_label.bind("<Button-1>", on_accounting_click)
        
        # Cursor'ı el işaretine çevir
        accounting_button.configure(cursor="hand2")
        accounting_label.configure(cursor="hand2")
        
        # Beklenen Danışanlar butonu
        waiting_clients_frame = tk.Frame(second_row_frame, bg="white", width=250, height=130, relief=tk.RAISED, bd=2)
        waiting_clients_frame.pack(side=tk.LEFT, padx=(0, 15))
        waiting_clients_frame.pack_propagate(False)
        
        # Tüm frame'i tıklanabilir yap
        def on_waiting_clients_click(event):
            # Beklenen Danışanlar ekranına git
            self.show_waiting_clients()
        
        waiting_clients_frame.bind("<Button-1>", on_waiting_clients_click)
        waiting_clients_frame.configure(cursor="hand2")
        
        # Emoji üstte, yazı altta, rozet sağ üstte
        waiting_clients_button = tk.Button(waiting_clients_frame, text="📖", font=("Arial", 28), 
                                         bg="white", relief=tk.FLAT, bd=0, width=3, height=1)
        waiting_clients_button.pack(pady=(20, 5))
        
        # Rozet sağ üst köşede
        badge2 = tk.Label(waiting_clients_frame, text="1", font=("Arial", 9, "bold"), 
                         bg="#27ae60", fg="white", width=3, height=1)
        badge2.place(x=210, y=10)  # Sağ üst köşe (genişletilmiş buton için)
        
        waiting_clients_label = tk.Label(waiting_clients_frame, text="Beklenen Danışanlar", 
                                       bg="white", fg="#2c3e50", font=("Arial", 11, "bold"))
        waiting_clients_label.pack()
        
        # Butonun tüm alanının tıklanabilir olması için tüm bileşenlere tıklama olayı ekle
        waiting_clients_button.bind("<Button-1>", on_waiting_clients_click)
        waiting_clients_label.bind("<Button-1>", on_waiting_clients_click)
        badge2.bind("<Button-1>", on_waiting_clients_click)
        
        # Cursor'ı el işaretine çevir
        waiting_clients_button.configure(cursor="hand2")
        waiting_clients_label.configure(cursor="hand2")
        badge2.configure(cursor="hand2")
        
        # Dikey ayırıcı çizgi - Sol ve sağ bölümler arası
        vertical_separator = tk.Frame(main_content_frame, bg="#bdc3c7", width=1)
        vertical_separator.pack(side=tk.LEFT, fill=tk.Y, padx=5)
        
        # Sağ bölüm - Günlük Danışan Çizelgesi (daha da daraltılmış)
        right_content_frame = tk.Frame(main_content_frame, bg="white", width=250)
        right_content_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))
        right_content_frame.pack_propagate(False)
        
        # Günlük Danışan Çizelgesi - Sağ bölümde
        schedule_frame = tk.Frame(right_content_frame, bg="white", bd=1, relief=tk.SOLID)
        schedule_frame.pack(fill=tk.BOTH, expand=True)
        
        schedule_header = tk.Frame(schedule_frame, bg="#f8f9fa")
        schedule_header.pack(fill=tk.X)
        
        schedule_title = tk.Label(schedule_header, text="Günlük Danışan Çizelgesi", 
                                 font=("Arial", 14, "bold"), bg="#f8f9fa", fg="#2c3e50", padx=15, pady=10)
        schedule_title.pack(side=tk.LEFT)
        
        # Tarih seçici ve temizleme butonu
        date_frame = tk.Frame(schedule_header, bg="#f8f9fa")
        date_frame.pack(side=tk.RIGHT, padx=15, pady=10)
        
        # Seçilen tarih için değişken
        self.selected_schedule_date = date.today()
        
        # Seçili randevu için değişken (silme işlemi için)
        self.selected_appointment = None
        
        # Tarih gösterimi (kullanıcı tarafından değiştirilemez)
        self.schedule_date_label = tk.Label(date_frame, 
                                           text=self.selected_schedule_date.strftime("%d/%m/%Y"), 
                                           bg="#f8f9fa", fg="#7f8c8d", font=("Arial", 10))
        self.schedule_date_label.pack(side=tk.LEFT)
        
        # Takvim ikonu (devre dışı/yalnızca gösterim)
        calendar_icon = tk.Label(date_frame, text="📅", font=("Arial", 12), 
                               bg="#f8f9fa", fg="#bdc3c7")
        calendar_icon.pack(side=tk.LEFT, padx=(5, 0))
        
        # Bu Randevuyu Sil butonu
        self.delete_appointment_button = tk.Button(date_frame, text="Bu Randevuyu Sil", 
                                font=("Arial", 8), bg="#e74c3c", fg="white",
                                command=self.delete_selected_appointment,
                                state=tk.DISABLED)
        self.delete_appointment_button.pack(side=tk.LEFT, padx=(10, 0))
        
        # Çizelge başlıkları
        columns_frame = tk.Frame(schedule_frame, bg="#f8f9fa")
        columns_frame.pack(fill=tk.X)
        
        headers = ["Saat", "Danışan Adı", "Diyetisyen", "Durum"]
        widths = [120, 150, 120, 100]
        
        for i, header in enumerate(headers):
            header_label = tk.Label(columns_frame, text=header, font=("Arial", 10, "bold"), 
                                   bg="#f8f9fa", fg="#2c3e50", width=widths[i]//8, anchor="w")
            header_label.pack(side=tk.LEFT, padx=5, pady=8)
        
        # İçerik alanı - Bugün için randevu yok mesajı
        self.schedule_content_frame = tk.Frame(schedule_frame, bg="white")
        self.schedule_content_frame.pack(fill=tk.BOTH, expand=True, pady=20)
        
        self.no_appointment_label = tk.Label(self.schedule_content_frame, text="Bugün için randevu bulunmuyor.", 
                                      font=("Arial", 12), bg="white", fg="#7f8c8d")
        self.no_appointment_label.pack(expand=True)
        # Mevcut verilerle günlük çizelgeyi doldur
        self.update_daily_schedule_display()
        
        # Sayfalama
        pagination_frame = tk.Frame(schedule_frame, bg="white")
        pagination_frame.pack(fill=tk.X, side=tk.BOTTOM, pady=10)
        
        prev_button = tk.Button(pagination_frame, text="Önceki", bg="#f8f9fa", fg="#2c3e50", 
                               relief=tk.FLAT, bd=1, font=("Arial", 9))
        prev_button.pack(side=tk.LEFT, padx=5, pady=5)
        
        page_button = tk.Button(pagination_frame, text="1", bg="#3498db", fg="white", 
                               relief=tk.FLAT, bd=1, font=("Arial", 9, "bold"))
        page_button.pack(side=tk.LEFT, padx=3, pady=5)
        
        next_button = tk.Button(pagination_frame, text="Sonraki", bg="#f8f9fa", fg="#2c3e50", 
                               relief=tk.FLAT, bd=1, font=("Arial", 9))
        next_button.pack(side=tk.LEFT, padx=5, pady=5)
        
        # Alt bilgi
        footer_frame = tk.Frame(self.page_frame, bg="#2c3e50")
        footer_frame.pack(fill=tk.X, side=tk.BOTTOM)
        
        footer_right = tk.Label(footer_frame, text="Diyetasist", 
                               font=("Arial", 10), bg="#2c3e50", fg="white")
        footer_right.pack(side=tk.RIGHT, padx=20, pady=5)
    
    def show_client_operations(self):
        """Danışan İşlemleri sayfasını gösterir"""
        self.clear_page()
        
        # Sayfa başlığı ve breadcrumb
        title_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=5)
        title_label = tk.Label(title_frame, text="Yeni Kayıt", font=("Arial", 14, "bold"), bg="#f0f2f5", fg="#333")
        title_label.pack(side=tk.LEFT)
        
        separator = ttk.Separator(self.page_frame, orient="horizontal")
        separator.pack(fill=tk.X, pady=5)
        
        # İki kolonlu ana alan
        form_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        form_frame.pack(fill=tk.X)
        
        left_col = tk.Frame(form_frame, bg="#f0f2f5")
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        right_col = tk.Frame(form_frame, bg="#f0f2f5")
        right_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(10, 0))
        
        # Kart: Hasta Bilgileri
        patient_card = tk.Frame(left_col, bg="white", bd=1, relief=tk.SOLID)
        patient_card.pack(fill=tk.BOTH, expand=True)
        header = tk.Label(patient_card, text="Hasta Bilgileri", font=("Arial", 11, "bold"), bg="#f0f2f5", fg="#333")
        header.pack(fill=tk.X)
        
        body = tk.Frame(patient_card, bg="white")
        body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        body.columnconfigure(0, weight=0)
        body.columnconfigure(1, weight=1)
        
        def add_field(parent, row_index, title_text, input_widget):
            label = tk.Label(parent, text=title_text, anchor="w", bg="white", fg="#333")
            label.grid(row=row_index, column=0, padx=(0, 10), pady=6, sticky="w")
            input_widget.grid(row=row_index, column=1, pady=6, sticky="ew")
            return input_widget
        
        self.yk_adi = add_field(body, 0, "Adı", tk.Entry(body))
        self.yk_soyadi = add_field(body, 1, "Soyadı", tk.Entry(body))
        self.yk_telefon = add_field(body, 2, "Telefon No", tk.Entry(body))
        self.yk_tc = add_field(body, 3, "TC No", tk.Entry(body))
        self.yk_cinsiyet = add_field(body, 4, "Cinsiyet", ttk.Combobox(body, values=["Kadın", "Erkek", "Diğer"], state="readonly"))
        self.yk_cinsiyet.set("")
        self.yk_dogum = add_field(body, 5, "Doğum Tarihi", tk.Entry(body))
        
        # Kart: Tanı ve Hedefler
        diagnosis_card = tk.Frame(right_col, bg="white", bd=1, relief=tk.SOLID)
        diagnosis_card.pack(fill=tk.BOTH, expand=True)
        d_header = tk.Label(diagnosis_card, text="Tanı ve Hedefler", font=("Arial", 11, "bold"), bg="#f0f2f5", fg="#333")
        d_header.pack(fill=tk.X)
        d_body = tk.Frame(diagnosis_card, bg="white")
        d_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        d_body.columnconfigure(0, weight=0)
        d_body.columnconfigure(1, weight=1)
        
        self.yk_diyetisyen = add_field(d_body, 0, "Diyetisyen", tk.Entry(d_body))
        self.yk_diyetisyen.insert(0, self.current_username)
        self.yk_diyetisyen.configure(state="readonly")
        self.yk_on_tani = add_field(d_body, 1, "Ön Tanı", ttk.Combobox(d_body, values=["Seçiniz", "Obezite", "İnsülin Direnci", "Diyabet"], state="readonly"))
        self.yk_on_tani.set("Seçiniz")
        self.yk_tam_tani = add_field(d_body, 2, "Tam Tanı", tk.Entry(d_body))
        self.yk_bas_kilo = add_field(d_body, 3, "Başlangıç Kilo", tk.Entry(d_body))
        self.yk_hedef_kilo = add_field(d_body, 4, "Hedef Kilo", tk.Entry(d_body))
        
        # Randevu Tarihi ve Saati alanları
        self.yk_randevu_tarihi = add_field(d_body, 5, "Randevu Tarihi", tk.Entry(d_body))
        self.yk_randevu_tarihi.insert(0, "gg/aa/yyyy")
        self.yk_randevu_tarihi.configure(fg="#999")
        
        # Tarih alanına odaklandığında placeholder'ı temizle
        def on_focus_in_date(event):
            if self.yk_randevu_tarihi.get() == "gg/aa/yyyy":
                self.yk_randevu_tarihi.delete(0, tk.END)
                self.yk_randevu_tarihi.configure(fg="#000")
        
        def on_focus_out_date(event):
            if not self.yk_randevu_tarihi.get():
                self.yk_randevu_tarihi.insert(0, "gg/aa/yyyy")
                self.yk_randevu_tarihi.configure(fg="#999")
        
        self.yk_randevu_tarihi.bind("<FocusIn>", on_focus_in_date)
        self.yk_randevu_tarihi.bind("<FocusOut>", on_focus_out_date)
        
        # Randevu Saati - Combobox ile seçim
        time_slots = ["Seçiniz", "09:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00", "16:00", "17:00"]
        self.yk_randevu_saati = add_field(d_body, 6, "Randevu Saati", 
                                         ttk.Combobox(d_body, values=time_slots, state="readonly", width=15))
        self.yk_randevu_saati.set("Seçiniz")
        
        # Kart: Medikal Bilgiler
        med_card = tk.Frame(self.page_frame, bg="white", bd=1, relief=tk.SOLID)
        med_card.pack(fill=tk.BOTH, expand=True, pady=10)
        med_header = tk.Label(med_card, text="Medikal Bilgiler", font=("Arial", 11, "bold"), bg="#f0f2f5", fg="#333")
        med_header.pack(fill=tk.X)
        self.yk_medikal = tk.Text(med_card, height=12)
        self.yk_medikal.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Alt aksiyon butonları
        actions = tk.Frame(self.page_frame, bg="#f0f2f5")
        actions.pack(fill=tk.X)
        tk.Button(actions, text="İptal", bg="#f0f2f5", relief=tk.FLAT, command=self.show_home_page).pack(side=tk.RIGHT, padx=5)
        save_button = tk.Button(actions, text="Kaydet", bg="#3498db", fg="white", relief=tk.FLAT, command=self.save_patient)
        save_button.pack(side=tk.RIGHT, padx=5)

    def show_patient_operations_menu(self):
        """Artık kullanılmıyor: Danışan İşlemleri sol menü altından açılıyor"""
        self.toggle_client_submenu()
    
    def show_ongoing_patients(self):
        """Devam eden hastaları listeler"""
        self.clear_page()
        
        # Başlık
        title_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=5)
        tk.Label(title_frame, text="Devam Eden Danışanlar", font=("Arial", 14, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT)
        
        # Mavi çizgi - daha belirgin
        separator_frame = tk.Frame(self.page_frame, bg="#f0f2f5", height=4)
        separator_frame.pack(fill=tk.X, pady=(5, 10))
        separator = tk.Frame(separator_frame, bg="#3498db", height=3)
        separator.pack(fill=tk.X)
        
        # Ana içerik ayırıcısı
        content_separator = tk.Frame(self.page_frame, bg="#bdc3c7", height=1)
        content_separator.pack(fill=tk.X, pady=5)
        
        # Hasta listesi
        list_frame = tk.Frame(self.page_frame, bg="white", bd=1, relief=tk.SOLID)
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        # Başlık satırı
        header_frame = tk.Frame(list_frame, bg="#f0f2f5")
        header_frame.pack(fill=tk.X)
        header_frame.grid_columnconfigure(0, weight=1)
        header_frame.grid_columnconfigure(1, weight=3)
        header_frame.grid_columnconfigure(2, weight=2)
        header_frame.grid_columnconfigure(3, weight=1)
        header_frame.grid_columnconfigure(4, weight=2)
        header_frame.grid_columnconfigure(5, weight=1)
        header_frame.grid_columnconfigure(6, weight=1)
        
        headers = ["ID", "Ad Soyad", "Telefon", "Cinsiyet", "Kayıt Tarihi", "Durum", "İşlemler"]
        for i, header in enumerate(headers):
            tk.Label(header_frame, text=header, font=("Arial", 10, "bold"), 
                    bg="#f0f2f5", fg="#333").grid(row=0, column=i, padx=5, pady=5, sticky="w")
        
        # Veritabanından aktif hastaları çek
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT id, ad, soyad, telefon, cinsiyet, kayit_tarihi, durum 
                FROM danisanlar WHERE durum = 'aktif' ORDER BY id DESC
            ''')
            patients = cursor.fetchall()
            
            # Hasta satırları
            for row_idx, patient in enumerate(patients):
                row_frame = tk.Frame(list_frame, bg="white")
                row_frame.pack(fill=tk.X)
                row_frame.grid_columnconfigure(0, weight=1)
                row_frame.grid_columnconfigure(1, weight=3)
                row_frame.grid_columnconfigure(2, weight=2)
                row_frame.grid_columnconfigure(3, weight=1)
                row_frame.grid_columnconfigure(4, weight=2)
                row_frame.grid_columnconfigure(5, weight=1)
                row_frame.grid_columnconfigure(6, weight=1)
                
                # Hasta bilgilerini göster
                for col_idx, value in enumerate(patient):
                    if col_idx == 1:  # Ad Soyad birleştir
                        display_value = f"{patient[1]} {patient[2]}"
                        tk.Label(row_frame, text=display_value, bg="white", fg="#333", 
                                anchor="w").grid(row=row_idx, column=col_idx, padx=5, pady=3, sticky="ew")
                    elif col_idx == 2:  # Soyadı atla
                        continue
                    else:
                        tk.Label(row_frame, text=str(value) if value else "-", bg="white", 
                                fg="#333", anchor="w").grid(row=row_idx, column=col_idx, padx=5, pady=3, sticky="ew")
                
                # İşlemler butonu
                action_button = tk.Button(row_frame, text="Detay", bg="#3498db", fg="white", 
                                        relief=tk.FLAT, width=8,
                                        command=lambda p=patient: self.open_patient_profile_from_row(p))
                action_button.grid(row=row_idx, column=6, padx=5, pady=3)
                
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta listesi yükleme hatası: {e}")
    
    def show_patient_diet_programs(self, patient_id):
        """Hastanın diyet programlarını gösterir"""
        # Yeni pencere oluştur
        diet_window = tk.Toplevel(self.root)
        diet_window.title("Diyet Programları")
        diet_window.geometry("900x600")
        diet_window.minsize(800, 500)
        
        # Hasta bilgilerini al
        cursor = self.conn.cursor()
        cursor.execute('SELECT ad, soyad FROM danisanlar WHERE id = ?', (patient_id,))
        patient = cursor.fetchone()
        
        if not patient:
            messagebox.showerror("Hata", "Hasta bulunamadı!")
            diet_window.destroy()
            return
            
        # Ana çerçeve
        main_frame = tk.Frame(diet_window, bg="#f0f2f5")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Başlık
        title_frame = tk.Frame(main_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=10, padx=20)
        
        title = tk.Label(title_frame, text=f"{patient[0]} {patient[1]} - Diyet Programları", 
                        font=("Arial", 16, "bold"), bg="#f0f2f5")
        title.pack(side=tk.LEFT)
        
        # İçerik alanı (kaydırılabilir)
        content_frame = tk.Frame(main_frame, bg="#f0f2f5")
        content_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Canvas ve scrollbar
        canvas = tk.Canvas(content_frame, bg="#f0f2f5")
        scrollbar = ttk.Scrollbar(content_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg="#f0f2f5")
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Fare tekerleği ile kaydırma
        def _on_mousewheel(event):
            try:
                canvas.yview_scroll(int(-1*(event.delta/120)), "units")
            except tk.TclError:
                # Canvas destroyed, ignore
                pass
        
        def bind_mousewheel(event):
            canvas.bind_all("<MouseWheel>", _on_mousewheel)
        
        def unbind_mousewheel(event):
            canvas.unbind_all("<MouseWheel>")
        
        canvas.bind("<Enter>", bind_mousewheel)
        canvas.bind("<Leave>", unbind_mousewheel)
        
        # Diyet programlarını al
        cursor.execute('''
            SELECT id, program_tarihi, genel_not, kahvalti_programi, kahvalti_kalori, 
                   ara_ogun_programi, ara_ogun_kalori, ogle_programi, ogle_kalori,
                   aksam_programi, aksam_kalori, olusturma_tarihi
            FROM diyet_programlari 
            WHERE danisan_id = ? 
            ORDER BY olusturma_tarihi DESC
        ''', (patient_id,))
        programs = cursor.fetchall()
        
        if not programs:
            no_data = tk.Label(scrollable_frame, text="Bu hasta için henüz diyet programı oluşturulmamış.", 
                              font=("Arial", 12), bg="#f0f2f5", fg="#666")
            no_data.pack(pady=20)
            
            # Yeni program oluştur butonu
            new_btn = tk.Button(scrollable_frame, text="Yeni Diyet Programı Oluştur", 
                               command=lambda: [diet_window.destroy(), self.render_diet_program_form(patient_id)],
                               bg="#4CAF50", fg="white", font=("Arial", 11), padx=10, pady=5)
            new_btn.pack(pady=10)
        else:
            # Yeni program oluştur butonu
            new_btn = tk.Button(scrollable_frame, text="Yeni Diyet Programı Oluştur", 
                               command=lambda: [diet_window.destroy(), self.render_diet_program_form(patient_id)],
                               bg="#4CAF50", fg="white", font=("Arial", 11), padx=10, pady=5)
            new_btn.pack(anchor="w", pady=10)
            
            # Programları listele
            for program in programs:
                program_frame = tk.Frame(scrollable_frame, bg="white", bd=1, relief="solid")
                program_frame.pack(fill="x", pady=10)
                
                # Üst bilgi çubuğu
                header = tk.Frame(program_frame, bg="#f0f0f0")
                header.pack(fill="x")
                
                date_label = tk.Label(header, text=f"Program Tarihi: {program[1]}", 
                                     font=("Arial", 11), bg="#f0f0f0")
                date_label.pack(side="left", padx=10, pady=5)
                
                created_label = tk.Label(header, text=f"Oluşturulma: {program[11]}", 
                                        font=("Arial", 9), bg="#f0f0f0", fg="#666")
                created_label.pack(side="right", padx=10, pady=5)
                
                # İçerik
                content = tk.Frame(program_frame, bg="white", padx=15, pady=10)
                content.pack(fill="x")
                
                # Genel not
                if program[2]:
                    note_label = tk.Label(content, text="Genel Not:", font=("Arial", 11, "bold"), 
                                         bg="white", anchor="w")
                    note_label.pack(fill="x", pady=(5, 0))
                    
                    note_text = tk.Label(content, text=program[2], font=("Arial", 10), 
                                        bg="white", anchor="w", justify="left", wraplength=700)
                    note_text.pack(fill="x", pady=(0, 10))
                
                # Kahvaltı
                if program[3]:
                    breakfast_frame = tk.Frame(content, bg="white")
                    breakfast_frame.pack(fill="x", pady=5)
                    
                    breakfast_label = tk.Label(breakfast_frame, text="Kahvaltı:", 
                                             font=("Arial", 11, "bold"), bg="white")
                    breakfast_label.pack(side="left")
                    
                    calorie_label = tk.Label(breakfast_frame, text=f"{program[4]} KCAL", 
                                           font=("Arial", 10), bg="white", fg="#e67e22")
                    calorie_label.pack(side="left", padx=10)
                    
                    breakfast_text = tk.Label(content, text=program[3], font=("Arial", 10), 
                                            bg="white", anchor="w", justify="left", wraplength=700)
                    breakfast_text.pack(fill="x")
                
                # Öğle yemeği
                if program[7]:
                    lunch_frame = tk.Frame(content, bg="white")
                    lunch_frame.pack(fill="x", pady=5)
                    
                    lunch_label = tk.Label(lunch_frame, text="Öğle Yemeği:", 
                                         font=("Arial", 11, "bold"), bg="white")
                    lunch_label.pack(side="left")
                    
                    calorie_label = tk.Label(lunch_frame, text=f"{program[8]} KCAL", 
                                           font=("Arial", 10), bg="white", fg="#e67e22")
                    calorie_label.pack(side="left", padx=10)
                    
                    lunch_text = tk.Label(content, text=program[7], font=("Arial", 10), 
                                        bg="white", anchor="w", justify="left", wraplength=700)
                    lunch_text.pack(fill="x")
                
                # Akşam yemeği
                if program[9]:
                    dinner_frame = tk.Frame(content, bg="white")
                    dinner_frame.pack(fill="x", pady=5)
                    
                    dinner_label = tk.Label(dinner_frame, text="Akşam Yemeği:", 
                                          font=("Arial", 11, "bold"), bg="white")
                    dinner_label.pack(side="left")
                    
                    calorie_label = tk.Label(dinner_frame, text=f"{program[10]} KCAL", 
                                           font=("Arial", 10), bg="white", fg="#e67e22")
                    calorie_label.pack(side="left", padx=10)
                    
                    dinner_text = tk.Label(content, text=program[9], font=("Arial", 10), 
                                         bg="white", anchor="w", justify="left", wraplength=700)
                    dinner_text.pack(fill="x")
                
                # Ara öğün
                if program[5]:
                    snack_frame = tk.Frame(content, bg="white")
                    snack_frame.pack(fill="x", pady=5)
                    
                    snack_label = tk.Label(snack_frame, text="Ara Öğün:", 
                                         font=("Arial", 11, "bold"), bg="white")
                    snack_label.pack(side="left")
                    
                    calorie_label = tk.Label(snack_frame, text=f"{program[6]} KCAL", 
                                           font=("Arial", 10), bg="white", fg="#e67e22")
                    calorie_label.pack(side="left", padx=10)
                    
                    snack_text = tk.Label(content, text=program[5], font=("Arial", 10), 
                                        bg="white", anchor="w", justify="left", wraplength=700)
                    snack_text.pack(fill="x")
        
        # Alt butonlar
        button_frame = tk.Frame(main_frame, bg="#f0f2f5")
        button_frame.pack(fill=tk.X, pady=10, padx=20)
        
        close_btn = tk.Button(button_frame, text="Kapat", 
                             command=diet_window.destroy,
                             bg="#95a5a6", fg="white", font=("Arial", 11), padx=10, pady=5)
        close_btn.pack(side="right")
        
        # Pencereyi ortala
        diet_window.update_idletasks()
        width = diet_window.winfo_width()
        height = diet_window.winfo_height()
        x = (diet_window.winfo_screenwidth() // 2) - (width // 2)
        y = (diet_window.winfo_screenheight() // 2) - (height // 2)
        diet_window.geometry('{}x{}+{}+{}'.format(width, height, x, y))
        
        # Pencereyi modal yap
        diet_window.transient(self.root)
        diet_window.grab_set()
        self.root.wait_window(diet_window)
        
    def show_patient_profile(self, patient_id=None):
        """Hasta Profili ekranını gösterir"""
        self.clear_page()
        
        # Eğer patient_id verilmişse, o hastanın bilgilerini yükle
        current_patient = None
        if patient_id:
            try:
                cursor = self.conn.cursor()
                cursor.execute('SELECT * FROM danisanlar WHERE id = ?', (patient_id,))
                current_patient = cursor.fetchone()
            except Exception as e:
                messagebox.showerror("Hata", f"Hasta bilgileri yükleme hatası: {e}")
                return
        
        # Başlık ve breadcrumb
        title_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=5)
        
        if current_patient:
            title_text = f"Hasta Profili - {current_patient[1]} {current_patient[2]}"
        else:
            title_text = "Hasta Profili"
            
        tk.Label(title_frame, text=title_text, font=("Arial", 14, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT)
        
        # Geri butonu
        back_button = tk.Button(title_frame, text="Geri", bg="#95a5a6", fg="white", 
                               relief=tk.FLAT, command=self.show_patient_operations_menu)
        back_button.pack(side=tk.RIGHT, padx=5)
        
        sep = ttk.Separator(self.page_frame, orient="horizontal")
        sep.pack(fill=tk.X, pady=5)
        
        if not current_patient:
            # Hasta seçimi
            select_frame = tk.Frame(self.page_frame, bg="white", bd=1, relief=tk.SOLID)
            select_frame.pack(fill=tk.BOTH, expand=True, pady=10)
            
            tk.Label(select_frame, text="Hasta Seçin", font=("Arial", 12, "bold"), 
                    bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=10)
            
            # Hasta listesi
            try:
                cursor = self.conn.cursor()
                cursor.execute('SELECT id, ad, soyad FROM danisanlar ORDER BY ad, soyad')
                patients = cursor.fetchall()
                
                for patient in patients:
                    patient_btn = tk.Button(select_frame, 
                                          text=f"{patient[1]} {patient[2]}", 
                                          bg="white", fg="#333", relief=tk.FLAT,
                                          command=lambda p_id=patient[0]: self.show_patient_profile(p_id))
                    patient_btn.pack(fill=tk.X, padx=10, pady=2)
                    
            except Exception as e:
                messagebox.showerror("Hata", f"Hasta listesi yükleme hatası: {e}")
            return
        
        # Hasta bilgilerini göster
        self.current_patient_id = current_patient[0]
        
        # Üst iki kart (Hasta Bilgileri ve Tanı/Hedefler)
        top_row = tk.Frame(self.page_frame, bg="#f0f2f5")
        top_row.pack(fill=tk.X)
        
        # Hasta Bilgileri kartı
        patient_card = tk.Frame(top_row, bg="white", bd=1, relief=tk.SOLID)
        patient_card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 8))
        tk.Label(patient_card, text="Hasta Bilgileri", font=("Arial", 11, "bold"), 
                bg="#f0f2f5", fg="#333").pack(fill=tk.X)
        patient_body = tk.Frame(patient_card, bg="white")
        patient_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        for i in range(2):
            patient_body.columnconfigure(i, weight=1)
        
        def table_row(parent, r, left_text, right_text):
            left = tk.Label(parent, text=left_text, bg="white", fg="#333", anchor="w")
            left.grid(row=r, column=0, sticky="ew", padx=(0, 8), pady=4)
            right = tk.Label(parent, text=right_text, bg="white", fg="#333", anchor="w")
            right.grid(row=r, column=1, sticky="ew", pady=4)
        
        table_row(patient_body, 0, "Adı", current_patient[1])
        table_row(patient_body, 1, "Soyadı", current_patient[2])
        table_row(patient_body, 2, "Telefon No", current_patient[3] if current_patient[3] else "-")
        table_row(patient_body, 3, "TC NO", current_patient[4] if current_patient[4] else "-")
        table_row(patient_body, 4, "Cinsiyet", current_patient[5] if current_patient[5] else "-")
        table_row(patient_body, 5, "Doğum Tarihi", current_patient[6] if current_patient[6] else "-")
        
        # Tanı ve Hedefler kartı
        diag_card = tk.Frame(top_row, bg="white", bd=1, relief=tk.SOLID)
        diag_card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0))
        tk.Label(diag_card, text="Tanı ve Hedefler", font=("Arial", 11, "bold"), 
                bg="#f0f2f5", fg="#333").pack(fill=tk.X)
        diag_body = tk.Frame(diag_card, bg="white")
        diag_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        for i in range(2):
            diag_body.columnconfigure(i, weight=1)
        table_row(diag_body, 0, "Diyetisyen", current_patient[7] if current_patient[7] else "-")
        table_row(diag_body, 1, "Ön Tanı", current_patient[8] if current_patient[8] else "-")
        table_row(diag_body, 2, "Tam Tanı", current_patient[9] if current_patient[9] else "-")
        table_row(diag_body, 3, "Başlangıç Kilo", f"{current_patient[10]} KG" if current_patient[10] else "-")
        table_row(diag_body, 4, "Hedef Kilo", f"{current_patient[11]} KG" if current_patient[11] else "-")
        table_row(diag_body, 5, "Mens. Dönemi", current_patient[13] if current_patient[13] else "-")
        
        # Alt orta: Medikal Bilgiler
        med_card = tk.Frame(self.page_frame, bg="white", bd=1, relief=tk.SOLID)
        med_card.pack(fill=tk.BOTH, expand=True, pady=10)
        med_header = tk.Frame(med_card, bg="#f0f2f5")
        med_header.pack(fill=tk.X)
        tk.Label(med_header, text="Medikal Bilgiler", font=("Arial", 11, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT)
        tk.Button(med_header, text="Büyük Görüntüle", bg="#f0f2f5", relief=tk.FLAT,
                 command=lambda: self.show_medikal_detail(current_patient[12])).pack(side=tk.RIGHT, padx=6, pady=4)
        tk.Label(med_card, text=current_patient[12] if current_patient[12] else "Medikal bilgi yok", 
                bg="white", fg="#333", anchor="w").pack(fill=tk.X, padx=10, pady=10)
        
        # Alt satır: Anamnez ve İşlemler
        bottom_row = tk.Frame(self.page_frame, bg="#f0f2f5")
        bottom_row.pack(fill=tk.X)
        
        anamnez_card = tk.Frame(bottom_row, bg="white", bd=1, relief=tk.SOLID)
        anamnez_card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 8))
        tk.Label(anamnez_card, text="Anamnez", font=("Arial", 11, "bold"), 
                bg="#f0f2f5", fg="#333").pack(fill=tk.X)
        tk.Label(anamnez_card, text=current_patient[14] if current_patient[14] else "Anamnez bilgisi yok", 
                bg="white", fg="#333", anchor="w").pack(fill=tk.X, padx=10, pady=10)
        
        right_col = tk.Frame(bottom_row, bg="#f0f2f5")
        right_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0))
        
        operations_card = tk.Frame(right_col, bg="white", bd=1, relief=tk.SOLID)
        operations_card.pack(fill=tk.X)
        tk.Label(operations_card, text="İşlemler", font=("Arial", 11, "bold"), 
                bg="#f0f2f5", fg="#333").pack(fill=tk.X)
        ops_body = tk.Frame(operations_card, bg="white")
        ops_body.pack(fill=tk.X, padx=10, pady=10)
        
        def op_button(parent, text, command):
            frame = tk.Frame(parent, bg="#f0f2f5", width=140, height=70)
            frame.pack_propagate(False)
            btn = tk.Button(frame, text=text, bg="white", relief=tk.FLAT, command=command)
            btn.pack(fill=tk.BOTH, expand=True)
            return frame
        
        op_row1 = tk.Frame(ops_body, bg="white")
        op_row1.pack(fill=tk.X)
        op_button(op_row1, "Bilgileri Değiştir", 
                 lambda: self.edit_patient_info(current_patient[0])).pack(side=tk.LEFT, padx=6, pady=4)
        op_button(op_row1, "Tedaviyi Sonlandır", 
                 lambda: self.end_treatment(current_patient[0])).pack(side=tk.LEFT, padx=6, pady=4)
        
        op_row2 = tk.Frame(ops_body, bg="white")
        op_row2.pack(fill=tk.X)
        op_button(op_row2, "Muhasebeye Git", 
                 lambda: self.go_to_accounting(current_patient[0])).pack(side=tk.LEFT, padx=6, pady=4)
        op_button(op_row2, "Ödeme Al", 
                 lambda: self.take_payment(current_patient[0])).pack(side=tk.LEFT, padx=6, pady=4)
        
        op_row3 = tk.Frame(ops_body, bg="white")
        op_row3.pack(fill=tk.X)
        op_button(op_row3, "Diyet Tablosu", 
                 lambda: self.show_patient_diet_programs(current_patient[0])).pack(side=tk.LEFT, padx=6, pady=4)
        
        # SMS kartı tamamen kaldırıldı
    
    def show_plans(self):
        """Plan ve Tedaviler sayfasını gösterir"""
        self.clear_page()
        
        
        # İçerik alanı
        container = tk.Frame(self.page_frame, bg="#f0f2f5")
        container.pack(fill=tk.BOTH, expand=True, pady=10)

        # Inline mod işareti
        self.inline_mode = True

        # Sol menüden gelen seçim varsa sadece ilgili içeriği göster; üstte büyük seçenek butonlarını gösterme
        open_key = getattr(self, 'plan_open_section', None)
        if open_key in ("new", "existing"):
            target_parent = container
            if open_key == "new":
                self.render_diet_program_form(target_parent)
            elif open_key == "existing":
                self.render_existing_diet_programs(target_parent)
            # Kullanıldıktan sonra temizle
            self.plan_open_section = None
            return

        # Sol menüden bir seçim yapılmadıysa, bilgi mesajı göster (orta ekranda tekrar seçenek butonları yok)
        info = tk.Frame(container, bg="#f0f2f5")
        info.pack(fill=tk.BOTH, expand=True)
        tk.Label(info, text="Soldaki menüden bir işlem seçin.", font=("Arial", 12), 
                bg="#f0f2f5", fg="#666").pack(pady=20)
    
    def show_templates(self):
        """Şablonlar sayfasını gösterir"""
        self.clear_page()
        
        
        # Ana içerik
        main_content = tk.Frame(self.page_frame, bg="white")
        main_content.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Başlık
        title_label = tk.Label(main_content, text="Diyet Programı Şablonları", 
                              font=("Arial", 24, "bold"), 
                              bg="white", fg="#2c3e50")
        title_label.pack(anchor="w", pady=(0, 20))
        
        # Alt başlık ve ekle butonu
        subtitle_frame = tk.Frame(main_content, bg="white")
        subtitle_frame.pack(fill=tk.X, pady=(0, 20))
        
        subtitle_label = tk.Label(subtitle_frame, text="Diyet Şablonları Listesi", 
                                 font=("Arial", 16, "bold"), 
                                 bg="white", fg="#34495e")
        subtitle_label.pack(side=tk.LEFT)
        
        add_button = tk.Button(subtitle_frame, text="+ Diyet Şablonu Ekle", 
                              bg="#3498db", fg="white", 
                              font=("Arial", 12, "bold"),
                              relief=tk.FLAT, padx=20, pady=8,
                              command=self.add_diet_template)
        add_button.pack(side=tk.RIGHT)
        
        # Tablo çerçevesi
        table_frame = tk.Frame(main_content, bg="white", relief=tk.SOLID, bd=1)
        table_frame.pack(fill=tk.BOTH, expand=True)
        
        # Tablo başlıkları
        header_frame = tk.Frame(table_frame, bg="#f0f2f5", height=40)
        header_frame.pack(fill=tk.X)
        header_frame.pack_propagate(False)
        
        headers = ["#", "Diyet Şablonu Adı", "Açıklama", "Güncelleme", "İşlem"]
        header_widths = [60, 200, 300, 120, 100]
        
        for i, (header, width) in enumerate(zip(headers, header_widths)):
            header_label = tk.Label(header_frame, text=header, 
                                  font=("Arial", 10, "bold"), 
                                  bg="#f0f2f5", fg="#333",
                                  width=width//8)
            header_label.pack(side=tk.LEFT, padx=5, pady=10)
        
        # Tablo içeriği
        self.templates_listbox = tk.Frame(table_frame, bg="white")
        self.templates_listbox.pack(fill=tk.BOTH, expand=True)
        
        # Şablonları yükle
        self.load_templates()
        
        # Footer
        footer_frame = tk.Frame(self.page_frame, bg="white")
        footer_frame.pack(fill=tk.X, pady=10)
        
        footer_left = tk.Label(footer_frame, text="DiyetAsist Yönetim Merkezi", 
                              font=("Arial", 10), 
                              bg="white", fg="#7f8c8d")
        footer_left.pack(side=tk.LEFT)
        
        footer_right = tk.Label(footer_frame, text="Copyright © 2019 DiyetAsist", 
                               font=("Arial", 10), 
                               bg="white", fg="#7f8c8d")
        footer_right.pack(side=tk.RIGHT)
    
    def load_templates(self):
        """Şablonları yükler ve listeler"""
        # Mevcut içeriği temizle
        for widget in self.templates_listbox.winfo_children():
            widget.destroy()
        
        try:
            cursor = self.conn.cursor()
            cursor.execute('SELECT id, sablon_adi, aciklama, kalori FROM diyet_sablonlari ORDER BY kalori')
            templates = cursor.fetchall()
            
            for i, (template_id, template_name, description, kalori) in enumerate(templates, 1):
                row_frame = tk.Frame(self.templates_listbox, bg="white", height=56)
                row_frame.pack(fill=tk.X, padx=5, pady=2)
                row_frame.pack_propagate(False)
                
                # Sıra numarası
                num_label = tk.Label(row_frame, text=str(i), 
                                   font=("Arial", 10), 
                                   bg="white", fg="#333",
                                   width=8)
                num_label.pack(side=tk.LEFT, padx=5, pady=10)
                
                # Şablon adı
                name_label = tk.Label(row_frame, text=template_name, 
                                    font=("Arial", 10), 
                                    bg="white", fg="#333",
                                    width=25)
                name_label.pack(side=tk.LEFT, padx=5, pady=10)
                
                # Açıklama
                desc_label = tk.Label(row_frame, text=description or "", 
                                    font=("Arial", 10), 
                                    bg="white", fg="#333",
                                    width=35)
                desc_label.pack(side=tk.LEFT, padx=5, pady=10)
                
                # Güncelle butonu - kendi sütununda
                update_frame = tk.Frame(row_frame, bg="white", width=120)
                update_frame.pack(side=tk.LEFT, padx=5, pady=6)
                # Butonun doğal yüksekliğine izin verelim
                update_frame.pack_propagate(True)
                
                update_btn = tk.Button(update_frame, text="Güncelle", 
                                     bg="#3498db", fg="white", 
                                     font=("Arial", 11, "bold"),
                                     relief=tk.FLAT, padx=15, pady=10,
                                     cursor="hand2",
                                     activebackground="#2e86c1",
                                     command=lambda tid=template_id: self.update_template(tid))
                update_btn.pack(expand=True, fill=tk.X)
                
                # Sil butonu - kendi sütununda
                delete_frame = tk.Frame(row_frame, bg="white", width=100)
                delete_frame.pack(side=tk.LEFT, padx=5, pady=6)
                # Butonun doğal yüksekliğine izin verelim
                delete_frame.pack_propagate(True)
                
                delete_btn = tk.Button(delete_frame, text="Sil", 
                                     bg="#e74c3c", fg="white", 
                                     font=("Arial", 11, "bold"),
                                     relief=tk.FLAT, padx=15, pady=10,
                                     cursor="hand2",
                                     activebackground="#cb4335",
                                     command=lambda tid=template_id: self.delete_template(tid))
                delete_btn.pack(expand=True, fill=tk.X)
                
        except Exception as e:
            messagebox.showerror("Hata", f"Şablonlar yüklenirken hata oluştu: {e}")
    
    def add_diet_template(self):
        """Yeni diyet şablonu ekleme penceresi"""
        window = tk.Toplevel(self.root)
        window.title("Yeni Diyet Şablonu")
        window.geometry("500x500")
        window.configure(bg="white")
        window.transient(self.root)
        window.grab_set()
        
        # Başlık
        title_label = tk.Label(window, text="Yeni Diyet Şablonu Ekle", 
                              font=("Arial", 16, "bold"), 
                              bg="white", fg="#2c3e50")
        title_label.pack(pady=20)
        
        # Form
        form_frame = tk.Frame(window, bg="white")
        form_frame.pack(fill=tk.BOTH, expand=True, padx=40, pady=20)
        
        # Şablon adı
        tk.Label(form_frame, text="Şablon Adı:", 
                font=("Arial", 12, "bold"), 
                bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
        
        name_entry = tk.Entry(form_frame, font=("Arial", 12), 
                             relief=tk.FLAT, bd=1, 
                             highlightthickness=1,
                             highlightcolor="#3498db")
        name_entry.pack(fill=tk.X, pady=(0, 20), ipady=8)
        
        # Açıklama
        tk.Label(form_frame, text="Açıklama:", 
                font=("Arial", 12, "bold"), 
                bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
        
        desc_text = tk.Text(form_frame, height=4, wrap=tk.WORD, 
                           font=("Arial", 12), 
                           relief=tk.FLAT, bd=1,
                           highlightthickness=1,
                           highlightcolor="#3498db")
        desc_text.pack(fill=tk.X, pady=(0, 20))
        
        # Kalori seçimi
        tk.Label(form_frame, text="Günlük Kalori Hedefi:", 
                font=("Arial", 12, "bold"), 
                bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
        
        calorie_frame = tk.Frame(form_frame, bg="white")
        calorie_frame.pack(fill=tk.X, pady=(0, 20))
        
        calorie_combo = ttk.Combobox(calorie_frame, values=[
            "1200 KCAL", "1300 KCAL", "1400 KCAL", "1500 KCAL", 
            "1600 KCAL", "1700 KCAL", "1800 KCAL", "1900 KCAL", 
            "2000 KCAL", "2100 KCAL", "2200 KCAL", "2300 KCAL", 
            "2400 KCAL", "2500 KCAL"
        ], font=("Arial", 12), state="readonly")
        calorie_combo.set("1500 KCAL")  # Varsayılan değer
        calorie_combo.pack(fill=tk.X, ipady=8)
        
        # Butonlar
        button_frame = tk.Frame(form_frame, bg="white")
        button_frame.pack(fill=tk.X, pady=10)
        
        def save_template():
            name = name_entry.get().strip()
            description = desc_text.get("1.0", tk.END).strip()
            calorie_text = calorie_combo.get()
            
            if not name:
                messagebox.showerror("Hata", "Şablon adı zorunludur!")
                return
            
            # Kalori değerini sayıya çevir
            calorie_value = int(calorie_text.split()[0])
            
            try:
                cursor = self.conn.cursor()
                cursor.execute('''
                    INSERT INTO diyet_sablonlari (sablon_adi, aciklama, kalori)
                    VALUES (?, ?, ?)
                ''', (name, description, calorie_value))
                self.conn.commit()
                messagebox.showinfo("Başarılı", "Şablon başarıyla eklendi!")
                window.destroy()
                self.load_templates()
            except Exception as e:
                messagebox.showerror("Hata", f"Şablon eklenirken hata oluştu: {e}")
        
        save_btn = tk.Button(button_frame, text="Kaydet", 
                           bg="#27ae60", fg="white", 
                           font=("Arial", 12, "bold"),
                           relief=tk.FLAT, padx=20, pady=8,
                           command=save_template)
        save_btn.pack(side=tk.RIGHT, padx=(10, 0))
        
        cancel_btn = tk.Button(button_frame, text="İptal", 
                             bg="#95a5a6", fg="white", 
                             font=("Arial", 12, "bold"),
                             relief=tk.FLAT, padx=20, pady=8,
                             command=window.destroy)
        cancel_btn.pack(side=tk.RIGHT)
    
    def update_template(self, template_id):
        """Şablon güncelleme penceresi"""
        try:
            cursor = self.conn.cursor()
            cursor.execute('SELECT sablon_adi, aciklama FROM diyet_sablonlari WHERE id = ?', (template_id,))
            template = cursor.fetchone()
            
            if not template:
                messagebox.showerror("Hata", "Şablon bulunamadı!")
                return
                
            template_name, template_desc = template
            
            window = tk.Toplevel(self.root)
            window.title("Şablon Güncelle")
            window.geometry("400x300")
            window.configure(bg="white")
            window.transient(self.root)
            window.grab_set()
            
            # Başlık
            title_label = tk.Label(window, text="Şablon Güncelle", 
                                  font=("Arial", 16, "bold"), 
                                  bg="white", fg="#2c3e50")
            title_label.pack(pady=20)
            
            # Form
            form_frame = tk.Frame(window, bg="white")
            form_frame.pack(fill=tk.BOTH, expand=True, padx=40, pady=20)
            
            # Şablon adı
            tk.Label(form_frame, text="Şablon Adı:", 
                    font=("Arial", 12, "bold"), 
                    bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
            
            name_entry = tk.Entry(form_frame, font=("Arial", 12), 
                                 relief=tk.FLAT, bd=1, 
                                 highlightthickness=1,
                                 highlightcolor="#3498db")
            name_entry.pack(fill=tk.X, pady=(0, 20), ipady=8)
            name_entry.insert(0, template_name)
            
            # Açıklama
            tk.Label(form_frame, text="Açıklama:", 
                    font=("Arial", 12, "bold"), 
                    bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
            
            desc_text = tk.Text(form_frame, height=4, wrap=tk.WORD, 
                               font=("Arial", 12), 
                               relief=tk.FLAT, bd=1,
                               highlightthickness=1,
                               highlightcolor="#3498db")
            desc_text.pack(fill=tk.X, pady=(0, 20))
            desc_text.insert("1.0", template_desc or "")
            
            # Butonlar
            button_frame = tk.Frame(form_frame, bg="white")
            button_frame.pack(fill=tk.X, pady=10)
            
            def save_changes():
                name = name_entry.get().strip()
                description = desc_text.get("1.0", tk.END).strip()
                
                if not name:
                    messagebox.showerror("Hata", "Şablon adı zorunludur!")
                    return
                
                try:
                    cursor.execute('''
                        UPDATE diyet_sablonlari 
                        SET sablon_adi = ?, aciklama = ?
                        WHERE id = ?
                    ''', (name, description, template_id))
                    self.conn.commit()
                    messagebox.showinfo("Başarılı", "Şablon başarıyla güncellendi!")
                    window.destroy()
                    self.load_templates()
                except Exception as e:
                    messagebox.showerror("Hata", f"Şablon güncellenirken hata oluştu: {e}")
            
            save_btn = tk.Button(button_frame, text="Güncelle", 
                               bg="#3498db", fg="white", 
                               font=("Arial", 12, "bold"),
                               relief=tk.FLAT, padx=20, pady=8,
                               command=save_changes)
            save_btn.pack(side=tk.RIGHT, padx=(10, 0))
            
            cancel_btn = tk.Button(button_frame, text="İptal", 
                                 bg="#95a5a6", fg="white", 
                                 font=("Arial", 12, "bold"),
                                 relief=tk.FLAT, padx=20, pady=8,
                                 command=window.destroy)
            cancel_btn.pack(side=tk.RIGHT)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Şablon bilgileri alınırken hata oluştu: {e}")
    
    def delete_template(self, template_id):
        """Şablon silme onayı"""
        try:
            cursor = self.conn.cursor()
            cursor.execute('SELECT sablon_adi FROM diyet_sablonlari WHERE id = ?', (template_id,))
            template = cursor.fetchone()
            
            if not template:
                messagebox.showerror("Hata", "Şablon bulunamadı!")
                return
                
            template_name = template[0]
            result = messagebox.askyesno("Onay", f"'{template_name}' şablonunu silmek istediğinizden emin misiniz?")
            
            if result:
                cursor.execute('DELETE FROM diyet_sablonlari WHERE id = ?', (template_id,))
                self.conn.commit()
                messagebox.showinfo("Başarılı", "Şablon başarıyla silindi!")
                self.load_templates()
                
        except Exception as e:
            messagebox.showerror("Hata", f"Şablon silinirken hata oluştu: {e}")
    
    
    
    def show_accounting(self):
        """Muhasebe İşlemleri sayfasını gösterir - Modern ve profesyonel tasarım"""
        self.clear_page()
        
        # Ana container - Modern tasarım
        main_container = tk.Frame(self.page_frame, bg="#f8f9fa")
        main_container.pack(fill=tk.BOTH, expand=True)
        
        # Başlık bölümü - Modern header
        header_frame = tk.Frame(main_container, bg="#ffffff", height=80)
        header_frame.pack(fill=tk.X, pady=(0, 20))
        header_frame.pack_propagate(False)
        
        header_content = tk.Frame(header_frame, bg="#ffffff")
        header_content.pack(fill=tk.BOTH, expand=True, padx=30, pady=20)
        
        # Sol taraf - Başlık
        left_header = tk.Frame(header_content, bg="#ffffff")
        left_header.pack(side=tk.LEFT, fill=tk.Y)
        
        # Ana başlık
        title_label = tk.Label(left_header, text="🧮 Muhasebe İşlemleri", 
                              font=("Segoe UI", 24, "bold"), 
                              bg="#ffffff", fg="#2c3e50")
        title_label.pack(anchor="w")
        
        # Alt başlık
        subtitle_label = tk.Label(left_header, text="Finansal işlemleri yönetin ve raporları görüntüleyin", 
                                 font=("Segoe UI", 12), 
                                 bg="#ffffff", fg="#7f8c8d")
        subtitle_label.pack(anchor="w", pady=(5, 0))
        
        # Sağ taraf - Aksiyon butonları
        right_header = tk.Frame(header_content, bg="#ffffff")
        right_header.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Butonlar container
        buttons_container = tk.Frame(right_header, bg="#ffffff")
        buttons_container.pack(anchor="e")
        
        # Alınan Ödeme butonu - Modern tasarım
        payment_btn = tk.Button(buttons_container, text="💰 Alınan Ödeme Ekle", 
                               bg="#27ae60", fg="white", 
                               font=("Segoe UI", 11, "bold"),
                               relief=tk.FLAT, padx=20, pady=10,
                               cursor="hand2",
                               command=self.add_payment)
        payment_btn.pack(side=tk.RIGHT, padx=(10, 0))
        
        # Sıfırla butonu - Modern tasarım
        reset_btn = tk.Button(buttons_container, text="🗑️ Verileri Sıfırla", 
                             bg="#e74c3c", fg="white", 
                             font=("Segoe UI", 11, "bold"),
                             relief=tk.FLAT, padx=20, pady=10,
                             cursor="hand2",
                             command=self.clear_all_payments)
        reset_btn.pack(side=tk.RIGHT)
        
        # Ana içerik alanı - Modern kart tasarımı
        content_container = tk.Frame(main_container, bg="#f8f9fa")
        content_container.pack(fill=tk.BOTH, expand=True, padx=20)
        
        # Sol kolon - Filtreler ve özet
        left_column = tk.Frame(content_container, bg="#f8f9fa")
        left_column.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        
        # Sağ kolon - Grafik ve detaylar
        right_column = tk.Frame(content_container, bg="#f8f9fa")
        right_column.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(10, 0))
        
        # Filtreler Kartı
        filters_card = tk.Frame(left_column, bg="#ffffff", relief=tk.FLAT, bd=0)
        filters_card.pack(fill=tk.X, pady=(0, 20))
        
        # Kart başlığı
        filters_header = tk.Frame(filters_card, bg="#f8f9fa", height=50)
        filters_header.pack(fill=tk.X)
        filters_header.pack_propagate(False)
        
        filters_title = tk.Label(filters_header, text="🔍 Filtreler", 
                               font=("Segoe UI", 16, "bold"), 
                               bg="#f8f9fa", fg="#2c3e50")
        filters_title.pack(side=tk.LEFT, padx=20, pady=15)
        
        # Kart içeriği
        filters_content = tk.Frame(filters_card, bg="#ffffff")
        filters_content.pack(fill=tk.X, padx=20, pady=20)
        
        # Tarih filtresi
        tk.Label(filters_content, text="Tarih Aralığı", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w", pady=(0, 8))
        
        date_frame = tk.Frame(filters_content, bg="#ffffff")
        date_frame.pack(fill=tk.X, pady=(0, 15))
        
        # Başlangıç tarihi (Ayın ilk günü)
        tk.Label(date_frame, text="Başlangıç:", 
                font=("Segoe UI", 10), 
                bg="#ffffff", fg="#7f8c8d").pack(side=tk.LEFT, padx=(0, 10))
        
        self.start_date_entry = tk.Entry(date_frame, font=("Segoe UI", 10), 
                                  relief=tk.FLAT, bd=1, 
                                  highlightthickness=2,
                                  highlightcolor="#3498db",
                                  highlightbackground="#e9ecef")
        self.start_date_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10), ipady=8)
        
        # Başlangıç tarihi: Ayın ilk günü
        today = date.today()
        first_day = today.replace(day=1)
        start_date_str = f"{first_day.day:02d}/{first_day.month:02d}/{first_day.year}"
        self.start_date_entry.insert(0, start_date_str)
        
        # Bitiş tarihi (Bugünün tarihi)
        tk.Label(date_frame, text="Bitiş:", 
                font=("Segoe UI", 10), 
                bg="#ffffff", fg="#7f8c8d").pack(side=tk.LEFT, padx=(0, 10))
        
        self.end_date_entry = tk.Entry(date_frame, font=("Segoe UI", 10), 
                                relief=tk.FLAT, bd=1, 
                                highlightthickness=2,
                                highlightcolor="#3498db",
                                highlightbackground="#e9ecef")
        self.end_date_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=8)
        
        # Bitiş tarihi: Bugünün tarihi
        end_date_str = f"{today.day:02d}/{today.month:02d}/{today.year}"
        self.end_date_entry.insert(0, end_date_str)
        
        # Filtrele butonu
        filter_btn = tk.Button(filters_content, text="🔍 Filtrele", 
                            bg="#3498db", fg="white", 
                            font=("Segoe UI", 10, "bold"),
                            relief=tk.FLAT, padx=15, pady=8,
                            cursor="hand2",
                            command=self.get_statistics)
        filter_btn.pack(anchor="w", pady=(10, 0))
        
        # Özet Kartı
        summary_card = tk.Frame(left_column, bg="#ffffff", relief=tk.FLAT, bd=0)
        summary_card.pack(fill=tk.X, pady=(0, 20))
        
        # Kart başlığı
        summary_header = tk.Frame(summary_card, bg="#f8f9fa", height=50)
        summary_header.pack(fill=tk.X)
        summary_header.pack_propagate(False)
        
        summary_title = tk.Label(summary_header, text="📊 Hesap Özeti", 
                               font=("Segoe UI", 16, "bold"), 
                               bg="#f8f9fa", fg="#2c3e50")
        summary_title.pack(side=tk.LEFT, padx=20, pady=15)
        
        # Kart içeriği
        summary_content = tk.Frame(summary_card, bg="#ffffff")
        summary_content.pack(fill=tk.X, padx=20, pady=20)
        
        # Alınan ödeme
        payment_frame = tk.Frame(summary_content, bg="#ffffff")
        payment_frame.pack(fill=tk.X, pady=(0, 15))
        
        tk.Label(payment_frame, text="Alınan Ödeme", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w")
        
        self.total_payment_label = tk.Label(payment_frame, text="0.00 TL", 
                                          font=("Segoe UI", 18, "bold"), 
                                          bg="#ffffff", fg="#27ae60")
        self.total_payment_label.pack(anchor="w", pady=(5, 0))
        
        # Ödeme sayısı
        count_frame = tk.Frame(summary_content, bg="#ffffff")
        count_frame.pack(fill=tk.X, pady=(0, 15))
        
        tk.Label(count_frame, text="Ödeme Sayısı", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w")
        
        self.payment_count_label = tk.Label(count_frame, text="0 Ödeme", 
                                          font=("Segoe UI", 14, "bold"), 
                                          bg="#ffffff", fg="#3498db")
        self.payment_count_label.pack(anchor="w", pady=(5, 0))
        
        # Ortalama ödeme
        average_frame = tk.Frame(summary_content, bg="#ffffff")
        average_frame.pack(fill=tk.X, pady=(0, 15))
        
        tk.Label(average_frame, text="Ortalama Ödeme", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w")
        
        self.average_payment_label = tk.Label(average_frame, text="0.00 TL", 
                                            font=("Segoe UI", 14, "bold"), 
                                            bg="#ffffff", fg="#f39c12")
        self.average_payment_label.pack(anchor="w", pady=(5, 0))
        
        # İstatistikleri Getir butonu
        get_stats_btn = tk.Button(summary_content, text="📈 İstatistikleri Güncelle", 
                                bg="#3498db", fg="white", 
                                font=("Segoe UI", 11, "bold"),
                                relief=tk.FLAT, padx=20, pady=10,
                                cursor="hand2",
                                command=self.get_statistics)
        get_stats_btn.pack(fill=tk.X, pady=(15, 0))
        
        # Ödeme Listesi Kartı - Görüntüdeki gibi minimal tasarım
        payments_card = tk.Frame(right_column, bg="#ffffff", relief=tk.FLAT, bd=0)
        payments_card.pack(fill=tk.BOTH, expand=True)
        
        # Kart içeriği - Doğrudan liste (başlık yok, görüntüdeki gibi)
        payments_content = tk.Frame(payments_card, bg="#ffffff")
        payments_content.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)
        
        # Ödeme listesi için scrollable area
        canvas = tk.Canvas(payments_content, bg="#ffffff", highlightthickness=0)
        scrollbar = ttk.Scrollbar(payments_content, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg="#ffffff")
        
        # Canvas window ID'sini sakla
        canvas_window_id = canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        
        def update_scroll_region(event):
            canvas.update_idletasks()
            # Scrollable frame'in minimum genişliğini canvas genişliğine eşitle
            canvas_width = canvas.winfo_width()
            if canvas_width > 1:
                try:
                    canvas.itemconfig(canvas_window_id, width=canvas_width)
                except:
                    pass
            canvas.configure(scrollregion=canvas.bbox("all"))
        
        def on_canvas_configure(event):
            try:
                canvas.itemconfig(canvas_window_id, width=event.width)
            except:
                pass
        
        scrollable_frame.bind("<Configure>", update_scroll_region)
        canvas.bind("<Configure>", on_canvas_configure)
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Ödeme listesi ve canvas referansını sakla
        self.payments_listbox = scrollable_frame
        self.payments_canvas = canvas
        
        # Mevcut ödemeleri yükle
        self.refresh_payments_list()
    
    def add_payment(self):
        """Alınan ödeme ekleme penceresi"""
        window = tk.Toplevel(self.root)
        window.title("Alınan Ödeme Ekle")
        window.geometry("800x700")
        window.configure(bg="white")
        window.transient(self.root)
        window.grab_set()
        
        # Başlık
        title_label = tk.Label(window, text="Alınan Ödeme Ekle", 
                              font=("Arial", 18, "bold"), 
                              bg="white", fg="#2c3e50")
        title_label.pack(pady=20)
        
        # Ana form
        form_frame = tk.Frame(window, bg="white")
        form_frame.pack(fill=tk.BOTH, expand=True, padx=40, pady=20)
        
        # Danışan seçimi
        tk.Label(form_frame, text="Danışan Seçin:", 
                font=("Arial", 12, "bold"), 
                bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
        
        # Danışan listesi için frame
        client_frame = tk.Frame(form_frame, bg="white", relief=tk.SOLID, bd=1)
        client_frame.pack(fill=tk.X, pady=(0, 15))
        
        # Listbox ve scrollbar
        listbox_frame = tk.Frame(client_frame, bg="white")
        listbox_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        client_listbox = tk.Listbox(listbox_frame, height=6, font=("Arial", 11))
        scrollbar = tk.Scrollbar(listbox_frame, orient=tk.VERTICAL, command=client_listbox.yview)
        client_listbox.configure(yscrollcommand=scrollbar.set)
        
        client_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Danışanları yükle
        self.load_clients_to_listbox(client_listbox)
        
        # Ödeme tarihi
        tk.Label(form_frame, text="Ödeme Tarihi:", 
                font=("Arial", 12, "bold"), 
                bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
        
        date_entry = tk.Entry(form_frame, font=("Arial", 12), 
                             relief=tk.FLAT, bd=1, 
                             highlightthickness=1,
                             highlightcolor="#3498db")
        date_entry.pack(fill=tk.X, pady=(0, 15), ipady=8)
        date_entry.insert(0, self.get_current_date())
        
        # Açıklama
        tk.Label(form_frame, text="Açıklama:", 
                font=("Arial", 12, "bold"), 
                bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
        
        desc_text = tk.Text(form_frame, height=3, wrap=tk.WORD, 
                           font=("Arial", 12), 
                           relief=tk.FLAT, bd=1,
                           highlightthickness=1,
                           highlightcolor="#3498db")
        desc_text.pack(fill=tk.X, pady=(0, 15))
        
        # Tutar
        tk.Label(form_frame, text="Tutar (TL):", 
                font=("Arial", 12, "bold"), 
                bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 5))
        
        amount_entry = tk.Entry(form_frame, font=("Arial", 12), 
                               relief=tk.FLAT, bd=1, 
                               highlightthickness=1,
                               highlightcolor="#3498db")
        amount_entry.pack(fill=tk.X, pady=(0, 20), ipady=8)
        
        # Butonlar
        button_frame = tk.Frame(form_frame, bg="white")
        button_frame.pack(fill=tk.X, pady=10)
        
        def save_payment():
            # Seçili danışanı al
            selection = client_listbox.curselection()
            if not selection:
                messagebox.showerror("Hata", "Lütfen bir danışan seçin!")
                return
            
            client_name = client_listbox.get(selection[0])
            date = date_entry.get().strip()
            description = desc_text.get("1.0", tk.END).strip()
            amount = amount_entry.get().strip()
            
            if not date or not amount:
                messagebox.showerror("Hata", "Tarih ve tutar alanları zorunludur!")
                return
            
            try:
                amount_float = float(amount)
                if amount_float <= 0:
                    messagebox.showerror("Hata", "Tutar pozitif bir sayı olmalıdır!")
                    return
            except ValueError:
                messagebox.showerror("Hata", "Geçerli bir tutar girin!")
                return
            
            # Ödemeyi kaydet
            success = self.save_payment_to_db(client_name, date, description, amount_float)
            if not success:
                return  # Hata mesajı zaten save_payment_to_db içinde gösterildi
            
            messagebox.showinfo("Başarılı", "Ödeme başarıyla kaydedildi!")
            window.destroy()
            
            # Ödeme listesini güncelle
            if hasattr(self, 'payments_listbox'):
                try:
                    self.refresh_payments_list()
                    # İstatistikleri de güncelle
                    if hasattr(self, 'get_statistics'):
                        self.get_statistics()
                except Exception as e:
                    print(f"Ödeme listesi güncellenirken hata: {e}")
                    import traceback
                    traceback.print_exc()
        
        save_btn = tk.Button(button_frame, text="Kaydet", 
                           bg="#27ae60", fg="white", 
                           font=("Arial", 12, "bold"),
                           relief=tk.FLAT, padx=20, pady=8,
                           command=save_payment)
        save_btn.pack(side=tk.RIGHT, padx=(10, 0))
        
        cancel_btn = tk.Button(button_frame, text="İptal", 
                             bg="#95a5a6", fg="white", 
                             font=("Arial", 12, "bold"),
                             relief=tk.FLAT, padx=20, pady=8,
                             command=window.destroy)
        cancel_btn.pack(side=tk.RIGHT)
    
    def load_clients_to_listbox(self, listbox):
        """Devam eden danışanları listbox'a yükler"""
        try:
            cursor = self.conn.cursor()
            
            # Önce tüm danışanları kontrol et
            cursor.execute('SELECT COUNT(*) FROM danisanlar')
            total_clients = cursor.fetchone()[0]
            
            # Devam eden danışanları bul
            cursor.execute('''
                SELECT DISTINCT ad, soyad 
                FROM danisanlar 
                WHERE durum = 'Devam Ediyor'
                ORDER BY ad, soyad
            ''')
            ongoing_clients = cursor.fetchall()
            
            # Eğer devam eden danışan yoksa, tüm danışanları göster
            if not ongoing_clients:
                cursor.execute('''
                    SELECT DISTINCT ad, soyad 
                    FROM danisanlar 
                    ORDER BY ad, soyad
                ''')
                all_clients = cursor.fetchall()
                
                for ad, soyad in all_clients:
                    full_name = f"{ad} {soyad}"
                    listbox.insert(tk.END, full_name)
                    
                if all_clients:
                    messagebox.showinfo("Bilgi", f"Devam eden danışan bulunamadı. Tüm danışanlar listelendi ({len(all_clients)} kişi).")
                else:
                    messagebox.showwarning("Uyarı", "Veritabanında hiç danışan bulunamadı!")
            else:
                for ad, soyad in ongoing_clients:
                    full_name = f"{ad} {soyad}"
                    listbox.insert(tk.END, full_name)
                    
                messagebox.showinfo("Bilgi", f"{len(ongoing_clients)} devam eden danışan listelendi.")
                
        except Exception as e:
            messagebox.showerror("Hata", f"Danışanlar yüklenirken hata oluştu: {e}")
    
    def get_current_date(self):
        """Güncel tarihi döndürür"""
        from datetime import datetime
        return datetime.now().strftime("%d.%m.%Y")
    
    def save_payment_to_db(self, client_name, date, description, amount):
        """Ödemeyi veritabanına kaydeder"""
        try:
            cursor = self.conn.cursor()
            
            # Danışan ID'sini bul
            ad, soyad = client_name.split(' ', 1)
            cursor.execute('SELECT id FROM danisanlar WHERE ad = ? AND soyad = ?', (ad, soyad))
            client = cursor.fetchone()
            
            if not client:
                messagebox.showerror("Hata", "Danışan bulunamadı!")
                return False
            
            client_id = client[0]
            
            # Tarih formatını dönüştür (DD.MM.YYYY -> YYYY-MM-DD)
            try:
                date_parts = date.replace('.', '/').split('/')
                if len(date_parts) == 3:
                    formatted_date = f"{date_parts[2]}-{date_parts[1].zfill(2)}-{date_parts[0].zfill(2)}"
                else:
                    formatted_date = date
            except:
                formatted_date = date
            
            # Ödemeyi kaydet
            cursor.execute('''
                INSERT INTO odemeler (danisan_id, ad_soyad, tarih, saat, aciklama, tutar, olusturma_tarihi)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (client_id, client_name, formatted_date, self.get_current_time(), description, amount, self.get_current_datetime()))
            
            self.conn.commit()
            return True
            
        except Exception as e:
            messagebox.showerror("Hata", f"Ödeme kaydedilirken hata oluştu: {e}")
            return False
    
    def clear_all_payments(self):
        """Tüm muhasebe verilerini siler (veritabanını sıfırlar)"""
        try:
            # Onay mesajı göster
            response = messagebox.askyesno(
                "Onay", 
                "Tüm muhasebe verilerini silmek istediğinizden emin misiniz?\n\nBu işlem geri alınamaz!",
                icon='warning'
            )
            
            if not response:
                return  # Kullanıcı iptal etti
            
            cursor = self.conn.cursor()
            cursor.execute('DELETE FROM odemeler')
            cursor.execute('DELETE FROM muhasebe')  # Muhasebe tablosunu da temizle
            self.conn.commit()
            messagebox.showinfo("Başarılı", "Tüm muhasebe verileri silindi!")
            
            # Ödeme listesini temizle
            if hasattr(self, 'payments_listbox'):
                for widget in self.payments_listbox.winfo_children():
                    widget.destroy()
            
            # Hesap özetini sıfırla (istatistikleri sıfırla)
            if hasattr(self, 'total_payment_label'):
                self.total_payment_label.config(text="0.00 TL")
            
            if hasattr(self, 'payment_count_label'):
                self.payment_count_label.config(text="0 Ödeme")
            
            if hasattr(self, 'average_payment_label'):
                self.average_payment_label.config(text="0.00 TL")
            
            # Ödeme listesini güncelle
            if hasattr(self, 'payments_listbox'):
                try:
                    self.refresh_payments_list()
                except Exception as e:
                    print(f"Ödeme listesi güncellenirken hata: {e}")
            
            # İstatistikleri güncelle
            if hasattr(self, 'start_date_entry') and hasattr(self, 'end_date_entry'):
                try:
                    self.get_statistics()
                except Exception as e:
                    print(f"İstatistikler güncellenirken hata: {e}")
                        
        except Exception as e:
            messagebox.showerror("Hata", f"Muhasebe verileri silinirken hata oluştu: {e}")
    
    def get_current_time(self):
        """Güncel saati döndürür"""
        from datetime import datetime
        return datetime.now().strftime("%H:%M")
    
    def get_current_datetime(self):
        """Güncel tarih ve saati döndürür"""
        from datetime import datetime
        return datetime.now().strftime("%d.%m.%Y %H:%M")
    
    def refresh_payments_list(self):
        """Ödeme listesini yeniler - Tarih/Saat, Danışan Adı, Ödeme Tutarı, Açıklama formatında"""
        if not hasattr(self, 'payments_listbox'):
            return
        
        try:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT ad_soyad, tarih, saat, tutar, aciklama
                FROM odemeler
                ORDER BY tarih DESC, saat DESC
            """)
            payments = cursor.fetchall()
            
            # Mevcut içeriği temizle
            for widget in self.payments_listbox.winfo_children():
                widget.destroy()
            
            # Başlık satırı - Görüntüdeki gibi minimal tasarım
            header_frame = tk.Frame(self.payments_listbox, bg="#f5f5f5", height=45)
            header_frame.pack(fill=tk.X, pady=(0, 0))
            header_frame.pack_propagate(False)
            
            # Başlık kolonları - Genişlikleri ayarla (piksel cinsinden daha geniş)
            headers = [
                ("Tarih/Saat", 30),
                ("Danışan", 35),
                ("Ödeme Tutarı", 20),
                ("Açıklama", 40)
            ]
            
            for header_text, width in headers:
                header_label = tk.Label(header_frame,
                                       text=header_text,
                                       font=("Segoe UI", 10),
                                       bg="#f5f5f5",
                                       fg="#2c3e50",
                                       width=width,
                                       anchor="w")
                header_label.pack(side=tk.LEFT, padx=10, pady=12)
            
            # Ödemeleri göster
            if len(payments) == 0:
                # Eğer ödeme yoksa bilgi mesajı - Görüntüdeki gibi
                no_payment_frame = tk.Frame(self.payments_listbox, bg="white")
                no_payment_frame.pack(fill=tk.BOTH, expand=True, padx=0, pady=50)
                
                no_payment_label = tk.Label(no_payment_frame,
                                          text="Henüz ödeme kaydı bulunmamaktadır.",
                                          font=("Segoe UI", 11),
                                          bg="white", fg="#7f8c8d")
                no_payment_label.pack()
            else:
                for i, (name, date, time, amount, description) in enumerate(payments, 1):
                    # Satır rengi - beyaz (görüntüdeki gibi temiz)
                    bg_color = "#ffffff"
                    
                    row_frame = tk.Frame(self.payments_listbox, bg=bg_color, height=50)
                    row_frame.pack(fill=tk.X, padx=0, pady=0)
                    row_frame.pack_propagate(False)
                    
                    # Tarih/Saat (birleşik, formatlanmış)
                    try:
                        # Tarihi dönüştür (YYYY-MM-DD -> DD/MM/YYYY)
                        if date and '-' in str(date):
                            date_parts = str(date).split('-')
                            if len(date_parts) == 3:
                                display_date = f"{date_parts[2]}/{date_parts[1]}/{date_parts[0]}"
                            else:
                                display_date = str(date)
                        else:
                            display_date = str(date) if date else ""
                        
                        # Saat bilgisini ekle
                        time_str = time if time else ""
                        if time_str and display_date:
                            date_time_str = f"{display_date} {time_str}"
                        elif display_date:
                            date_time_str = display_date
                        else:
                            date_time_str = ""
                    except:
                        date_time_str = f"{str(date) if date else ''} {str(time) if time else ''}".strip()
                    
                    date_time_label = tk.Label(row_frame,
                                              text=date_time_str,
                                              font=("Segoe UI", 10),
                                              bg=bg_color, fg="#333333",
                                              width=30,
                                              anchor="w")
                    date_time_label.pack(side=tk.LEFT, padx=10, pady=15)
                    
                    # Danışan Adı
                    name_label = tk.Label(row_frame,
                                        text=name if name else "Bilinmiyor",
                                        font=("Segoe UI", 10),
                                        bg=bg_color, fg="#333333",
                                        width=35,
                                        anchor="w")
                    name_label.pack(side=tk.LEFT, padx=10, pady=15)
                    
                    # Ödeme Tutarı (formatlanmış)
                    try:
                        amount_float = float(amount) if amount else 0
                        formatted_amount = f"{amount_float:,.2f} TL"
                    except:
                        formatted_amount = f"{amount} TL" if amount else "0.00 TL"
                    
                    amount_label = tk.Label(row_frame,
                                          text=formatted_amount,
                                          font=("Segoe UI", 10),
                                          bg=bg_color, fg="#333333",
                                          width=20,
                                          anchor="w")
                    amount_label.pack(side=tk.LEFT, padx=10, pady=15)
                    
                    # Açıklama
                    description_text = description if description else "-"
                    # Uzun açıklamaları kısalt (60 karakterden fazlasını kes)
                    if len(description_text) > 60:
                        description_text = description_text[:57] + "..."
                    
                    description_label = tk.Label(row_frame,
                                                text=description_text,
                                                font=("Segoe UI", 10),
                                                bg=bg_color, fg="#333333",
                                                width=40,
                                                anchor="w")
                    description_label.pack(side=tk.LEFT, padx=10, pady=15)
            
            # Canvas scroll region'ını güncelle
            if hasattr(self, 'payments_canvas'):
                self.payments_canvas.update_idletasks()
                self.payments_canvas.configure(scrollregion=self.payments_canvas.bbox("all"))
                
        except Exception as e:
            print(f"Ödeme listesi yüklenirken hata: {e}")
            import traceback
            traceback.print_exc()
    
    def remove_sample_payment(self):
        """Mevcut örnek ödeme verilerini siler"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("DELETE FROM odemeler WHERE ad_soyad = 'KEVSER YILMAZ'")
            self.conn.commit()
            print("Örnek ödeme verisi silindi")
        except Exception as e:
            print(f"Örnek ödeme silinirken hata: {e}")
    
    def get_statistics(self):
        """Tarih aralığına göre istatistikleri getirir"""
        try:
            # Gerekli widget'ların var olduğunu kontrol et
            if not hasattr(self, 'start_date_entry') or not hasattr(self, 'end_date_entry'):
                print("Tarih entry'leri bulunamadı, muhasebe sayfası açık olmayabilir")
                return
            
            if not hasattr(self, 'payments_listbox'):
                print("Ödeme listesi widget'ı bulunamadı, muhasebe sayfası açık olmayabilir")
                return
            
            print("İstatistikler getiriliyor...")  # Debug
            
            start_date = self.start_date_entry.get().strip()
            end_date = self.end_date_entry.get().strip()
            
            print(f"Başlangıç tarihi: {start_date}")  # Debug
            print(f"Bitiş tarihi: {end_date}")  # Debug
            
            if not start_date or not end_date:
                messagebox.showerror("Hata", "Lütfen başlangıç ve bitiş tarihlerini girin!")
                return
            
            # Tarih formatını dönüştür (DD/MM/YYYY veya DD.MM.YYYY -> YYYY-MM-DD)
            try:
                # Hem '/' hem '.' ayırıcısını destekle
                start_date = start_date.replace('.', '/')
                end_date = end_date.replace('.', '/')
                
                start_parts = start_date.split('/')
                end_parts = end_date.split('/')
                
                if len(start_parts) == 3 and len(end_parts) == 3:
                    # Tarihleri datetime objelerine çevir ve karşılaştır
                    start_dt = datetime(int(start_parts[2]), int(start_parts[1]), int(start_parts[0]))
                    end_dt = datetime(int(end_parts[2]), int(end_parts[1]), int(end_parts[0]))
                    
                    # Küçük tarihi başlangıca, büyük tarihi bitişe yerleştir
                    if start_dt > end_dt:
                        start_dt, end_dt = end_dt, start_dt
                        # Entry alanlarını da güncelle
                        self.start_date_entry.delete(0, tk.END)
                        self.start_date_entry.insert(0, f"{start_dt.day:02d}/{start_dt.month:02d}/{start_dt.year}")
                        self.end_date_entry.delete(0, tk.END)
                        self.end_date_entry.insert(0, f"{end_dt.day:02d}/{end_dt.month:02d}/{end_dt.year}")
                    
                    start_formatted = f"{start_dt.year}-{start_dt.month:02d}-{start_dt.day:02d}"
                    end_formatted = f"{end_dt.year}-{end_dt.month:02d}-{end_dt.day:02d}"
                else:
                    messagebox.showerror("Hata", "Tarih formatı hatalı! DD/MM/YYYY veya DD.MM.YYYY formatında girin.")
                    return
            except:
                messagebox.showerror("Hata", "Tarih formatı hatalı! DD/MM/YYYY veya DD.MM.YYYY formatında girin.")
                return
            
            cursor = self.conn.cursor()
            
            # Debug: Tüm ödemeleri kontrol et
            cursor.execute('SELECT id, ad_soyad, tarih, saat, aciklama, tutar FROM odemeler ORDER BY tarih DESC, saat DESC')
            all_payments = cursor.fetchall()
            print(f"Veritabanındaki TOPLAM ödeme sayısı: {len(all_payments)}")  # Debug
            
            cursor.execute('''
                SELECT SUM(tutar) FROM odemeler 
                WHERE tarih >= ? AND tarih <= ?
            ''', (start_formatted, end_formatted))
            
            result = cursor.fetchone()
            total_amount = result[0] if result[0] else 0
            
            print(f"Filtreli toplam tutar: {total_amount}, Tarih aralığı: {start_formatted} - {end_formatted}")  # Debug
            
            # Ödemeleri filtrele
            cursor.execute('''
                SELECT id, ad_soyad, tarih, saat, aciklama, tutar 
                FROM odemeler 
                WHERE tarih >= ? AND tarih <= ?
                ORDER BY tarih DESC, saat DESC
            ''', (start_formatted, end_formatted))
            
            payments = cursor.fetchall()
            
            print(f"Filtreli ödeme sayısı: {len(payments)}")  # Debug
            if payments:
                print(f"İlk ödeme örneği: {payments[0]}")  # Debug
            
            # Günlük ödeme istatistiklerini hesapla
            daily_stats = {}
            for payment in payments:
                payment_date = payment[2]  # tarih (YYYY-MM-DD formatında)
                amount = payment[5]  # tutar
                
                # Tarihi key olarak kullan (aynı format)
                if payment_date not in daily_stats:
                    daily_stats[payment_date] = {'count': 0, 'total': 0}
                
                daily_stats[payment_date]['count'] += 1
                daily_stats[payment_date]['total'] += float(amount) if amount else 0
            
            # Günlük ortalama ödemeleri hesapla
            daily_averages = []
            for date, stats in daily_stats.items():
                daily_avg = stats['total'] / stats['count']
                daily_averages.append(daily_avg)
            
            # Genel günlük ortalama (tüm günlerin ortalaması)
            if daily_averages:
                overall_daily_avg = sum(daily_averages) / len(daily_averages)
            else:
                overall_daily_avg = 0
            
            # Toplam ödeme sayısı (seçili tarih aralığındaki)
            total_payment_count = len(payments)
            
            # İstatistikleri güncelle ve göster (liste güncellemesi refresh_payments_list ile yapılacak)
            print("İstatistikler güncelleniyor...")  # Debug
            self.update_statistics_display(total_amount, total_payment_count, start_date, end_date, overall_daily_avg)
            print("İstatistikler güncellendi!")  # Debug
            
        except Exception as e:
            messagebox.showerror("Hata", f"İstatistikler getirilirken hata oluştu: {e}")
    
    def update_statistics_display(self, total_amount, payment_count, start_date, end_date, daily_average=None):
        """İstatistik görünümünü günceller"""
        try:
            print(f"İstatistik güncelleme - Toplam: {total_amount}, Sayı: {payment_count}")  # Debug
            
            # Toplam ödeme tutarını güncelle
            if hasattr(self, 'total_payment_label'):
                self.total_payment_label.config(text=f"{total_amount:,.2f} TL")
                print("Toplam ödeme güncellendi")  # Debug
            else:
                print("total_payment_label bulunamadı!")  # Debug
            
            # Ödeme sayısını güncelle
            if hasattr(self, 'payment_count_label'):
                self.payment_count_label.config(text=f"{payment_count} Ödeme")
                print("Ödeme sayısı güncellendi")  # Debug
            else:
                print("payment_count_label bulunamadı!")  # Debug
            
            # Tarih aralığını güncelle
            if hasattr(self, 'date_range_label'):
                self.date_range_label.config(text=f"{start_date} - {end_date}")
                print("Tarih aralığı güncellendi")  # Debug
            else:
                print("date_range_label bulunamadı!")  # Debug
            
            # Ortalama ödeme tutarını hesapla ve göster (günlük ortalama)
            if hasattr(self, 'average_payment_label'):
                if daily_average is not None:
                    # Günlük ortalama kullan
                    self.average_payment_label.config(text=f"{daily_average:,.2f} TL")
                elif payment_count > 0:
                    # Eski hesaplama (toplam / sayı)
                    average_amount = total_amount / payment_count
                    self.average_payment_label.config(text=f"{average_amount:,.2f} TL")
                else:
                    self.average_payment_label.config(text="0.00 TL")
                print("Ortalama ödeme güncellendi")  # Debug
            else:
                print("average_payment_label bulunamadı!")  # Debug
                    
        except Exception as e:
            print(f"İstatistik görünümü güncellenirken hata: {e}")
    
    def show_settings(self):
        """Sistem Ayarları sayfasını gösterir - Modern ve profesyonel tasarım"""
        self.clear_page()
        
        # Ana container - Modern tasarım
        main_container = tk.Frame(self.page_frame, bg="#f8f9fa")
        main_container.pack(fill=tk.BOTH, expand=True)
        
        # Başlık bölümü - Modern header
        header_frame = tk.Frame(main_container, bg="#ffffff", height=80)
        header_frame.pack(fill=tk.X, pady=(0, 20))
        header_frame.pack_propagate(False)
        
        header_content = tk.Frame(header_frame, bg="#ffffff")
        header_content.pack(fill=tk.BOTH, expand=True, padx=30, pady=20)
        
        # Ana başlık
        title_label = tk.Label(header_content, text="⚙️ Sistem Ayarları", 
                              font=("Segoe UI", 24, "bold"), 
                              bg="#ffffff", fg="#2c3e50")
        title_label.pack(anchor="w")
        
        # Alt başlık
        subtitle_label = tk.Label(header_content, text="Uygulama ayarlarını yönetin ve özelleştirin", 
                                 font=("Segoe UI", 12), 
                                 bg="#ffffff", fg="#7f8c8d")
        subtitle_label.pack(anchor="w", pady=(5, 0))
        
        # Scroll yapılabilir container oluştur
        canvas_frame = tk.Frame(main_container, bg="#f8f9fa")
        canvas_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))
        
        # Canvas ve scrollbar
        canvas = tk.Canvas(canvas_frame, bg="#f8f9fa", highlightthickness=0)
        scrollbar = ttk.Scrollbar(canvas_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg="#f8f9fa")
        
        canvas_window = canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # Scroll ayarları - Mouse wheel (güvenli şekilde)
        def _on_mousewheel(event):
            try:
                if event.widget == canvas or canvas.winfo_containing(event.x_root, event.y_root):
                    canvas.yview_scroll(int(-1*(event.delta/120)), "units")
            except:
                pass  # Widget silinmiş olabilir, sessizce geç
        
        # Canvas'a odaklandığında mouse wheel'ı bağla
        def on_canvas_enter(event):
            canvas.bind_all("<MouseWheel>", _on_mousewheel)
        
        def on_canvas_leave(event):
            canvas.unbind_all("<MouseWheel>")
        
        canvas.bind("<Enter>", on_canvas_enter)
        canvas.bind("<Leave>", on_canvas_leave)
        
        # Canvas genişliğini ayarla
        def configure_canvas_width(event):
            canvas_width = event.width
            canvas.itemconfig(canvas_window, width=canvas_width)
        
        # Scroll region'ı güncelle
        def configure_scroll_region(event):
            canvas.configure(scrollregion=canvas.bbox("all"))
        
        canvas.bind("<Configure>", configure_canvas_width)
        scrollable_frame.bind("<Configure>", configure_scroll_region)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Ayarlar grid - Modern kart tasarımı (scrollable_frame içine)
        settings_container = scrollable_frame
        
        # Sol kolon
        left_column = tk.Frame(settings_container, bg="#f8f9fa")
        left_column.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        
        # Sağ kolon
        right_column = tk.Frame(settings_container, bg="#f8f9fa")
        right_column.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(10, 0))
        
        # Genel Ayarlar Kartı
        general_card = tk.Frame(left_column, bg="#ffffff", relief=tk.FLAT, bd=0)
        general_card.pack(fill=tk.X, pady=(0, 20))
        
        # Kart başlığı
        general_header = tk.Frame(general_card, bg="#f8f9fa", height=50)
        general_header.pack(fill=tk.X)
        general_header.pack_propagate(False)
        
        general_title = tk.Label(general_header, text="🏢 Genel Ayarlar", 
                               font=("Segoe UI", 16, "bold"), 
                               bg="#f8f9fa", fg="#2c3e50")
        general_title.pack(side=tk.LEFT, padx=20, pady=15)
        
        # Kart içeriği
        general_content = tk.Frame(general_card, bg="#ffffff")
        general_content.pack(fill=tk.X, padx=20, pady=20)
        
        # Sistem adı
        tk.Label(general_content, text="Sistem Adı", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w", pady=(0, 8))
        
        system_name_entry = tk.Entry(general_content, font=("Segoe UI", 11), 
                                   relief=tk.FLAT, bd=1, 
                                   highlightthickness=2,
                                   highlightcolor="#3498db",
                                   highlightbackground="#e9ecef")
        system_name_entry.pack(fill=tk.X, pady=(0, 20), ipady=10)
        system_name_entry.insert(0, "DiyetAsist Yönetim Sistemi")
        
        # Varsayılan diyetisyen
        tk.Label(general_content, text="Varsayılan Diyetisyen", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w", pady=(0, 8))
        
        dietitian_entry = tk.Entry(general_content, font=("Segoe UI", 11), 
                                 relief=tk.FLAT, bd=1, 
                                 highlightthickness=2,
                                 highlightcolor="#3498db",
                                 highlightbackground="#e9ecef")
        dietitian_entry.pack(fill=tk.X, pady=(0, 20), ipady=10)
        dietitian_entry.insert(0, self.current_username)
        
        # Dil seçimi
        tk.Label(general_content, text="Dil", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w", pady=(0, 8))
        
        language_var = tk.StringVar(value=self.current_language)
        language_combo = ttk.Combobox(general_content, textvariable=language_var, 
                                    values=["Türkçe", "English"], 
                                    state="readonly", font=("Segoe UI", 11))
        language_combo.pack(fill=tk.X, pady=(0, 20), ipady=10)
        
        # Güvenlik Ayarları Kartı
        security_card = tk.Frame(left_column, bg="#ffffff", relief=tk.FLAT, bd=0)
        security_card.pack(fill=tk.X, pady=(0, 20))
        
        # Kart başlığı
        security_header = tk.Frame(security_card, bg="#f8f9fa", height=50)
        security_header.pack(fill=tk.X)
        security_header.pack_propagate(False)
        
        security_title = tk.Label(security_header, text="🔒 Güvenlik Ayarları", 
                                font=("Segoe UI", 16, "bold"), 
                                bg="#f8f9fa", fg="#2c3e50")
        security_title.pack(side=tk.LEFT, padx=20, pady=15)
        
        # Kart içeriği
        security_content = tk.Frame(security_card, bg="#ffffff")
        security_content.pack(fill=tk.X, padx=20, pady=20)
        
        # Oturum süresi
        tk.Label(security_content, text="Oturum Süresi (dakika)", 
                font=("Segoe UI", 12, "bold"), 
                bg="#ffffff", fg="#2c3e50").pack(anchor="w", pady=(0, 8))
        
        session_entry = tk.Entry(security_content, font=("Segoe UI", 11), 
                               relief=tk.FLAT, bd=1, 
                               highlightthickness=2,
                               highlightcolor="#3498db",
                               highlightbackground="#e9ecef")
        session_entry.pack(fill=tk.X, pady=(0, 20), ipady=10)
        session_entry.insert(0, "30")
        
        # Şifre değiştir butonu - Modern tasarım
        change_password_btn = tk.Button(security_content, text="🔑 Şifre Değiştir", 
                                      bg="#e74c3c", fg="white", 
                                      font=("Segoe UI", 11, "bold"),
                                      relief=tk.FLAT, padx=20, pady=10,
                                      cursor="hand2",
                                      command=self.change_password)
        change_password_btn.pack(fill=tk.X, pady=(0, 10))
        
        # Veritabanı Ayarları Kartı
        database_card = tk.Frame(right_column, bg="#ffffff", relief=tk.FLAT, bd=0)
        database_card.pack(fill=tk.X, pady=(0, 20))
        
        # Kart başlığı
        database_header = tk.Frame(database_card, bg="#f8f9fa", height=50)
        database_header.pack(fill=tk.X)
        database_header.pack_propagate(False)
        
        database_title = tk.Label(database_header, text="💾 Veritabanı Ayarları", 
                                font=("Segoe UI", 16, "bold"), 
                                bg="#f8f9fa", fg="#2c3e50")
        database_title.pack(side=tk.LEFT, padx=20, pady=15)
        
        # Kart içeriği
        database_content = tk.Frame(database_card, bg="#ffffff")
        database_content.pack(fill=tk.X, padx=20, pady=20)
        
        # Yardımcı: tutarlı, tam genişlikte ayar butonu oluştur
        def create_settings_button(parent, text, bg, command):
            btn = tk.Button(parent,
                            text=text,
                            bg=bg,
                            fg="white",
                            font=("Segoe UI", 11, "bold"),
                            relief=tk.FLAT,
                            padx=20,
                            pady=10,
                            cursor="hand2",
                            anchor="w")
            btn.configure(command=command)
            btn.pack(fill=tk.X, pady=(0, 10))
            return btn

        # Düzgün ve sıralı butonlar
        create_settings_button(database_content, "📦 Veritabanı Yedekle", "#27ae60", self.backup_database)
        create_settings_button(database_content, "🔄 Veritabanı Geri Yükle", "#f39c12", self.restore_database)
        create_settings_button(database_content, "🗂️ Günlük Çizelgeyi CSV Dışa Aktar", "#2980b9", self.export_daily_schedule_csv)
        create_settings_button(database_content, "📄 Ödemeleri CSV Dışa Aktar", "#16a085", self.export_payments_csv)
        create_settings_button(database_content, "🗑️ Veritabanı Temizle", "#e74c3c", self.cleanup_database)
        
        # Sistem Bilgileri Kartı
        system_info_card = tk.Frame(right_column, bg="#ffffff", relief=tk.FLAT, bd=0)
        system_info_card.pack(fill=tk.X, pady=(0, 20))
        
        # Kart başlığı
        system_info_header = tk.Frame(system_info_card, bg="#f8f9fa", height=50)
        system_info_header.pack(fill=tk.X)
        system_info_header.pack_propagate(False)
        
        system_info_title = tk.Label(system_info_header, text="ℹ️ Sistem Bilgileri", 
                                   font=("Segoe UI", 16, "bold"), 
                                   bg="#f8f9fa", fg="#2c3e50")
        system_info_title.pack(side=tk.LEFT, padx=20, pady=15)
        
        # Kart içeriği
        system_info_content = tk.Frame(system_info_card, bg="#ffffff")
        system_info_content.pack(fill=tk.X, padx=20, pady=20)
        
        # Sistem bilgileri
        info_text = f"""Versiyon: 1.0.0
Son Güncelleme: {datetime.now().strftime('%d.%m.%Y')}
Kullanıcı: {self.current_username}
Veritabanı: SQLite"""
        
        info_label = tk.Label(system_info_content, text=info_text, 
                            font=("Segoe UI", 10), 
                            bg="#ffffff", fg="#7f8c8d",
                            justify=tk.LEFT)
        info_label.pack(anchor="w")
        
        # Kaydet butonu - tam genişlik, düzenli ve hizalı
        save_frame = tk.Frame(left_column, bg="#f8f9fa")
        save_frame.pack(fill=tk.X, pady=(0, 20))
        save_btn = tk.Button(save_frame, text="💾 Ayarları Kaydet",
                             bg="#3498db", fg="white",
                             font=("Segoe UI", 12, "bold"),
                             relief=tk.FLAT, padx=20, pady=12,
                             cursor="hand2",
                             anchor="w",
                             command=lambda: self.save_settings(
                                 language_var.get(),
                                 system_name_entry.get(),
                                 dietitian_entry.get(),
                                 session_entry.get()
                             ))
        save_btn.pack(fill=tk.X)
        
    
    def save_settings(self, selected_language="Türkçe", system_name="", default_dietitian="", session_time=""):
        """Sistem ayarlarını kaydeder"""
        try:
            import json
            import os
            
            # Mevcut ayarları oku
            settings_file = os.path.join(os.path.dirname(__file__), "settings.json")
            current_settings = {}
            
            if os.path.exists(settings_file):
                with open(settings_file, "r", encoding="utf-8") as f:
                    current_settings = json.load(f)
            
            # Yeni ayarları güncelle
            new_settings = {
                "language": selected_language,
                "system_name": system_name or "DiyetAsist Yönetim Sistemi",
                "default_dietitian": default_dietitian or "MURAT DEMİR",
                "session_time": session_time or "30"
            }
            new_settings.update(current_settings)
            
            # Ayarları kaydet
            with open(settings_file, "w", encoding="utf-8") as f:
                json.dump(new_settings, f, ensure_ascii=False, indent=2)
            
            messagebox.showinfo("Başarılı", "Sistem ayarları başarıyla kaydedildi!")
            
        except Exception as e:
            messagebox.showerror("Hata", f"Ayarlar kaydedilirken hata oluştu: {e}")

    def log_event(self, event: str, details: str = ""):
        """Basit audit log kaydı."""
        try:
            cursor = self.conn.cursor()
            cursor.execute(
                "INSERT INTO audit_log (event, details) VALUES (?, ?)",
                (event, details)
            )
            self.conn.commit()
        except Exception as _:
            pass

    def export_daily_schedule_csv(self):
        """Günlük çizelgeyi CSV olarak dışa aktarır."""
        try:
            import csv
            from tkinter import filedialog
            cursor = self.conn.cursor()
            cursor.execute(
                "SELECT danisan_adi, diyetisyen, tarih_saat, durum FROM gunluk_cizelge ORDER BY tarih_saat ASC"
            )
            rows = cursor.fetchall()
            if not rows:
                messagebox.showinfo("Bilgi", "Dışa aktarılacak randevu bulunamadı.")
                return
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV", "*.csv")],
                title="Günlük Çizelgeyi Kaydet"
            )
            if not file_path:
                return
            with open(file_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Danışan Adı", "Diyetisyen", "Tarih Saat", "Durum"])
                writer.writerows(rows)
            messagebox.showinfo("Başarılı", "Günlük çizelge CSV olarak kaydedildi.")
            try:
                self.log_event("export_schedule_csv", file_path)
            except Exception:
                pass
        except Exception as e:
            messagebox.showerror("Hata", f"Dışa aktarma hatası: {e}")

    def export_payments_csv(self):
        """Ödemeleri CSV olarak dışa aktarır."""
        try:
            import csv
            from tkinter import filedialog
            cursor = self.conn.cursor()
            cursor.execute(
                "SELECT ad_soyad, tarih, saat, aciklama, tutar FROM odemeler ORDER BY tarih DESC, saat DESC"
            )
            rows = cursor.fetchall()
            if not rows:
                messagebox.showinfo("Bilgi", "Dışa aktarılacak ödeme kaydı bulunamadı.")
                return
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV", "*.csv")],
                title="Ödemeleri Kaydet"
            )
            if not file_path:
                return
            with open(file_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Ad Soyad", "Tarih", "Saat", "Açıklama", "Tutar"])
                writer.writerows(rows)
            messagebox.showinfo("Başarılı", "Ödemeler CSV olarak kaydedildi.")
            try:
                self.log_event("export_payments_csv", file_path)
            except Exception:
                pass
        except Exception as e:
            messagebox.showerror("Hata", f"Dışa aktarma hatası: {e}")
    
    def change_password(self):
        """Şifre değiştirme penceresi"""
        window = tk.Toplevel(self.root)
        window.title("Şifre Değiştir")
        window.geometry("420x300")
        window.configure(bg="white")
        window.transient(self.root)
        window.grab_set()
        
        tk.Label(window, text="Şifre Değiştir", 
                font=("Arial", 16, "bold"), 
                bg="white", fg="#2c3e50").pack(pady=20)
        
        form_frame = tk.Frame(window, bg="white")
        form_frame.pack(fill=tk.BOTH, expand=True, padx=30, pady=10)
        
        tk.Label(form_frame, text="Mevcut Şifre:", 
                font=("Arial", 11), bg="white", fg="#333").pack(anchor="w", pady=(0, 5))
        old_row = tk.Frame(form_frame, bg="white")
        old_row.pack(fill=tk.X, pady=(0, 15))
        old_pass = tk.Entry(old_row, font=("Arial", 11), show="*")
        old_pass.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=8)
        def _toggle_old():
            old_pass.config(show="" if old_pass.cget("show") == "*" else "*")
        tk.Button(old_row, text="👁", bg="#ecf0f1", relief=tk.FLAT, width=3,
                  command=_toggle_old).pack(side=tk.LEFT, padx=6)
        
        tk.Label(form_frame, text="Yeni Şifre:", 
                font=("Arial", 11), bg="white", fg="#333").pack(anchor="w", pady=(0, 5))
        new_row = tk.Frame(form_frame, bg="white")
        new_row.pack(fill=tk.X, pady=(0, 15))
        new_pass = tk.Entry(new_row, font=("Arial", 11), show="*")
        new_pass.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=8)
        def _toggle_new():
            new_pass.config(show="" if new_pass.cget("show") == "*" else "*")
        tk.Button(new_row, text="👁", bg="#ecf0f1", relief=tk.FLAT, width=3,
                  command=_toggle_new).pack(side=tk.LEFT, padx=6)
        
        tk.Label(form_frame, text="Yeni Şifre (Tekrar):", 
                font=("Arial", 11), bg="white", fg="#333").pack(anchor="w", pady=(0, 5))
        new2_row = tk.Frame(form_frame, bg="white")
        new2_row.pack(fill=tk.X, pady=(0, 15))
        new_pass2 = tk.Entry(new2_row, font=("Arial", 11), show="*")
        new_pass2.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=8)
        def _toggle_new2():
            new_pass2.config(show="" if new_pass2.cget("show") == "*" else "*")
        tk.Button(new2_row, text="👁", bg="#ecf0f1", relief=tk.FLAT, width=3,
                  command=_toggle_new2).pack(side=tk.LEFT, padx=6)
        # İlk odak mevcut şifre alanında olsun
        try:
            old_pass.focus_set()
        except Exception:
            pass
        
        def save_password():
            if new_pass.get() != new_pass2.get():
                messagebox.showerror("Hata", "Yeni şifreler eşleşmiyor!")
                return
            
            if len(new_pass.get()) < 4:
                messagebox.showerror("Hata", "Şifre en az 4 karakter olmalıdır!")
                return
            
            # Önce mevcut şifreyi doğrula, sonra yeni şifreyi users tablosuna kaydet
            try:
                cursor = self.conn.cursor()
                cursor.execute("SELECT password_hash FROM users WHERE username = ?", (self.current_username,))
                row = cursor.fetchone()
                if not row or not verify_password(old_pass.get().strip(), row[0]):
                    messagebox.showerror("Hata", "Mevcut şifre hatalı!")
                    return
                cursor.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                             (hash_password(new_pass.get().strip()), self.current_username))
                self.conn.commit()
                messagebox.showinfo("Başarılı", "Şifre başarıyla değiştirildi!")
                window.destroy()
            except Exception as e:
                messagebox.showerror("Hata", f"Şifre değiştirilirken hata oluştu: {e}")
        
        btn_frame = tk.Frame(window, bg="white")
        btn_frame.pack(pady=15)
        
        # Ekle butonu (Kaydet ile aynı işlemi yapar)
        tk.Button(btn_frame, text="Ekle", bg="#3498db", fg="white",
                 font=("Arial", 11, "bold"), padx=16, pady=8,
                 command=save_password).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame, text="Kaydet", bg="#27ae60", fg="white",
                 font=("Arial", 11, "bold"), padx=20, pady=8,
                 command=save_password).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame, text="İptal", bg="#95a5a6", fg="white",
                 font=("Arial", 11, "bold"), padx=20, pady=8,
                 command=window.destroy).pack(side=tk.LEFT, padx=5)
         
        # Enter tuşu ile kaydet
        try:
            window.bind("<Return>", lambda _e: save_password())
        except Exception:
            pass
    
    def backup_database(self):
        """Veritabanını yedekler"""
        try:
            import shutil
            from datetime import datetime
            import os
            
            db_path = os.path.join(os.path.dirname(__file__), "diet_database.db")
            backup_dir = os.path.join(os.path.dirname(__file__), "backups")
            
            if not os.path.exists(backup_dir):
                os.makedirs(backup_dir)
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_path = os.path.join(backup_dir, f"diet_database_backup_{timestamp}.db")
            
            shutil.copy2(db_path, backup_path)
            messagebox.showinfo("Başarılı", f"Veritabanı yedeklendi!\n\nYedek: {backup_path}")
            # Günlüğe yaz
            try:
                self.log_event("backup", f"Yedek: {backup_path}")
            except Exception:
                pass
            
        except Exception as e:
            messagebox.showerror("Hata", f"Yedekleme sırasında hata oluştu: {e}")
    
    def restore_database(self):
        """Veritabanını geri yükler"""
        try:
            import os
            import shutil
            from tkinter import filedialog
            
            backup_file = filedialog.askopenfilename(
                title="Yedek Dosyası Seç",
                filetypes=[("Database files", "*.db"), ("All files", "*.*")]
            )
            
            if not backup_file:
                return
            
            response = messagebox.askyesno(
                "Onay", 
                "Bu işlem mevcut veritabanını değiştirecek. Emin misiniz?"
            )
            
            if not response:
                return
            
            db_path = os.path.join(os.path.dirname(__file__), "diet_database.db")
            shutil.copy2(backup_file, db_path)
            
            messagebox.showinfo("Başarılı", "Veritabanı geri yüklendi! Programı yeniden başlatmanız gerekebilir.")
            # Günlüğe yaz
            try:
                self.log_event("restore", f"Dosya: {backup_file}")
            except Exception:
                pass
            
        except Exception as e:
            messagebox.showerror("Hata", f"Geri yükleme sırasında hata oluştu: {e}")
    
    def cleanup_database(self):
        """Veritabanını temizler (eski/geçersiz verileri siler)"""
        try:
            response = messagebox.askyesno(
                "Onay", 
                "Veritabanı temizleme işlemi eski verileri silebilir. Devam etmek istiyor musunuz?",
                icon='warning'
            )
            
            if not response:
                return
            
            cursor = self.conn.cursor()
            
            # Örnek: 1 yıldan eski randevuları sil
            cursor.execute("""
                DELETE FROM randevular 
                WHERE tarih < date('now', '-1 year')
            """)
            
            deleted = cursor.rowcount
            self.conn.commit()
            
            messagebox.showinfo("Başarılı", f"Veritabanı temizlendi. {deleted} eski kayıt silindi.")
            # Günlüğe yaz
            try:
                self.log_event("cleanup", f"Silinen kayıt: {deleted}")
            except Exception:
                pass
            
        except Exception as e:
            messagebox.showerror("Hata", f"Temizleme sırasında hata oluştu: {e}")
    
    def restart_program(self):
        """Programı yeniden başlatır"""
        import sys
        import os
        
        try:
            # Mevcut programı kapat
            self.root.quit()
            self.root.destroy()
            
            # Yeni programı başlat
            python = sys.executable
            os.execl(python, python, *sys.argv)
        except Exception as e:
            messagebox.showerror("Hata", f"Program yeniden başlatılırken hata oluştu: {e}")
    
    def load_language_setting(self):
        """Kaydedilmiş dil ayarını yükler"""
        try:
            import json
            import os
            
            settings_file = os.path.join(os.path.dirname(__file__), "settings.json")
            if os.path.exists(settings_file):
                with open(settings_file, "r", encoding="utf-8") as f:
                    settings = json.load(f)
                    return settings.get("language", "Türkçe")
            return "Türkçe"
        except Exception:
            return "Türkçe"
    
    def save_patient(self):
        """Hasta bilgilerini veritabanına kaydeder"""
        try:
            # Form verilerini al
            ad = self.yk_adi.get().strip()
            soyad = self.yk_soyadi.get().strip()
            telefon = self.yk_telefon.get().strip()
            tc_no = self.yk_tc.get().strip()
            cinsiyet = self.yk_cinsiyet.get()
            dogum_tarihi = self.yk_dogum.get().strip()
            on_tani = self.yk_on_tani.get()
            tam_tani = self.yk_tam_tani.get().strip()
            baslangic_kilo = self.yk_bas_kilo.get().strip()
            hedef_kilo = self.yk_hedef_kilo.get().strip()
            medikal_bilgiler = self.yk_medikal.get("1.0", tk.END).strip()
            randevu_tarihi = self.yk_randevu_tarihi.get().strip()
            randevu_saati = self.yk_randevu_saati.get().strip()
            
            # Placeholder'ları temizle
            if randevu_tarihi == "gg/aa/yyyy":
                randevu_tarihi = ""
            if randevu_saati == "Seçiniz" or not randevu_saati:
                randevu_saati = ""
            
            # Zorunlu alanları kontrol et
            if not ad or not soyad:
                messagebox.showerror("Hata", "Ad ve soyad alanları zorunludur!")
                return
            
            # Veritabanına kaydet
            cursor = self.conn.cursor()
            cursor.execute('''
                INSERT INTO danisanlar (ad, soyad, telefon, tc_no, cinsiyet, dogum_tarihi, 
                                      diyetisyen, on_tani, tam_tani, baslangic_kilo, hedef_kilo, 
                                      medikal_bilgiler, kayit_tarihi, durum)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (ad, soyad, telefon, tc_no, cinsiyet, dogum_tarihi, 
                  self.current_username, on_tani, tam_tani, baslangic_kilo, hedef_kilo, 
                  medikal_bilgiler, datetime.now().strftime("%Y-%m-%d"), 'aktif'))
            
            self.conn.commit()
            
            # Eğer randevu bilgileri doldurulmuşsa, günlük çizelgeye ekle
            if randevu_tarihi and randevu_saati:
                try:
                    # Tarih formatını kontrol et ve düzelt (gg/aa/yyyy -> yyyy-mm-dd)
                    tarih_formatli = randevu_tarihi
                    if "/" in randevu_tarihi:
                        tarih_parcalar = randevu_tarihi.split("/")
                        if len(tarih_parcalar) == 3:
                            gun, ay, yil = tarih_parcalar
                            tarih_formatli = f"{yil}-{ay.zfill(2)}-{gun.zfill(2)}"
                    
                    # Randevu bilgilerini günlük çizelgeye ekle
                    client_name = f"{ad} {soyad}"
                    dietitian = self.current_username
                    if not self.add_client_to_daily_schedule(client_name, dietitian, tarih_formatli, randevu_saati):
                        # Randevu eklenemedi (mükerrer randevu var), uyarı mesajı zaten gösterildi
                        pass
                except Exception as e:
                    print(f"Randevu çizelgeye eklenirken hata: {e}")
                    # Randevu eklenemese bile hasta kaydı başarılı olduğu için devam et
            
            messagebox.showinfo("Başarılı", "Hasta bilgileri başarıyla kaydedildi!")
            
            # Formu temizle
            self.clear_patient_form()
            
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta kaydetme hatası: {e}")
    
    def clear_patient_form(self):
        """Hasta formunu temizler"""
        self.yk_adi.delete(0, tk.END)
        self.yk_soyadi.delete(0, tk.END)
        self.yk_telefon.delete(0, tk.END)
        self.yk_tc.delete(0, tk.END)
        self.yk_cinsiyet.set("")
        self.yk_dogum.delete(0, tk.END)
        self.yk_on_tani.set("Seçiniz")
        self.yk_tam_tani.delete(0, tk.END)
        self.yk_bas_kilo.delete(0, tk.END)
        self.yk_hedef_kilo.delete(0, tk.END)
        # Randevu alanlarını da temizle (placeholder'ları geri getir)
        self.yk_randevu_tarihi.delete(0, tk.END)
        self.yk_randevu_tarihi.insert(0, "gg/aa/yyyy")
        self.yk_randevu_tarihi.configure(fg="#999")
        # Randevu saati combobox'ını temizle
        if hasattr(self.yk_randevu_saati, 'set'):
            self.yk_randevu_saati.set("Seçiniz")
        self.yk_medikal.delete("1.0", tk.END)
    
    def show_all_patients(self):
        """Tüm hastaları listeler"""
        self.clear_page()
        
        # Başlık
        title_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=5)
        tk.Label(title_frame, text="Tüm Hastalar", font=("Arial", 14, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT)
        
        # Yeni hasta ekle butonu
        add_button = tk.Button(title_frame, text="Yeni Hasta Ekle", bg="#3498db", 
                              fg="white", relief=tk.FLAT, command=self.show_client_operations)
        add_button.pack(side=tk.RIGHT, padx=5)
        
        separator = ttk.Separator(self.page_frame, orient="horizontal")
        separator.pack(fill=tk.X, pady=5)
        
        # Hasta listesi
        list_frame = tk.Frame(self.page_frame, bg="white", bd=1, relief=tk.SOLID)
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        # Başlık satırı
        header_frame = tk.Frame(list_frame, bg="#f0f2f5")
        header_frame.pack(fill=tk.X)
        header_frame.grid_columnconfigure(0, weight=1)
        header_frame.grid_columnconfigure(1, weight=3)
        header_frame.grid_columnconfigure(2, weight=2)
        header_frame.grid_columnconfigure(3, weight=1)
        header_frame.grid_columnconfigure(4, weight=2)
        header_frame.grid_columnconfigure(5, weight=1)
        header_frame.grid_columnconfigure(6, weight=1)
        
        headers = ["ID", "Ad Soyad", "Telefon", "Cinsiyet", "Kayıt Tarihi", "Durum", "İşlemler"]
        for i, header in enumerate(headers):
            tk.Label(header_frame, text=header, font=("Arial", 10, "bold"), 
                    bg="#f0f2f5", fg="#333").grid(row=0, column=i, padx=5, pady=5, sticky="w")
        
        # Veritabanından hastaları çek
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT id, ad, soyad, telefon, cinsiyet, kayit_tarihi, durum 
                FROM danisanlar ORDER BY id DESC
            ''')
            patients = cursor.fetchall()
            
            # Hasta satırları
            for row_idx, patient in enumerate(patients):
                row_frame = tk.Frame(list_frame, bg="white")
                row_frame.pack(fill=tk.X)
                row_frame.grid_columnconfigure(0, weight=1)
                row_frame.grid_columnconfigure(1, weight=3)
                row_frame.grid_columnconfigure(2, weight=2)
                row_frame.grid_columnconfigure(3, weight=1)
                row_frame.grid_columnconfigure(4, weight=2)
                row_frame.grid_columnconfigure(5, weight=1)
                row_frame.grid_columnconfigure(6, weight=1)
                
                # Hasta bilgilerini göster
                for col_idx, value in enumerate(patient):
                    if col_idx == 1:  # Ad Soyad birleştir
                        display_value = f"{patient[1]} {patient[2]}"
                        tk.Label(row_frame, text=display_value, bg="white", fg="#333", 
                                anchor="w").grid(row=row_idx, column=col_idx, padx=5, pady=3, sticky="ew")
                    elif col_idx == 2:  # Soyadı atla
                        continue
                    else:
                        tk.Label(row_frame, text=str(value) if value else "-", bg="white", 
                                fg="#333", anchor="w").grid(row=row_idx, column=col_idx, padx=5, pady=3, sticky="ew")
                
                # İşlemler butonu
                action_button = tk.Button(row_frame, text="Detay", bg="#3498db", fg="white", 
                                        relief=tk.FLAT, width=8,
                                        command=lambda p=patient: self.open_patient_profile_from_row(p))
                action_button.grid(row=row_idx, column=6, padx=5, pady=3)
                
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta listesi yükleme hatası: {e}")
    
    def show_patient_detail(self, patient_id):
        """Seçilen hastanın detaylarını gösterir"""
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT * FROM danisanlar WHERE id = ?
            ''', (patient_id,))
            patient = cursor.fetchone()
            
            if not patient:
                messagebox.showerror("Hata", "Hasta bulunamadı!")
                return
            
            # Hasta detay penceresi
            detail_window = tk.Toplevel(self.root)
            detail_window.title(f"Hasta Detayı - {patient[1]} {patient[2]}")
            detail_window.geometry("600x500")
            detail_window.configure(bg="#f0f2f5")
            
            # Başlık
            title_frame = tk.Frame(detail_window, bg="#3498db", height=40)
            title_frame.pack(fill=tk.X)
            tk.Label(title_frame, text=f"Hasta Detayı - {patient[1]} {patient[2]}", 
                    font=("Arial", 14, "bold"), bg="#3498db", fg="white").pack(pady=10)
            
            # İçerik
            content_frame = tk.Frame(detail_window, bg="#f0f2f5")
            content_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
            
            # Hasta bilgileri
            info_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
            info_frame.pack(fill=tk.X, pady=5)
            
            tk.Label(info_frame, text="Hasta Bilgileri", font=("Arial", 12, "bold"), 
                    bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            info_body = tk.Frame(info_frame, bg="white")
            info_body.pack(fill=tk.X, padx=10, pady=10)
            
            patient_info = [
                ("Ad:", patient[1]),
                ("Soyad:", patient[2]),
                ("Telefon:", patient[3]),
                ("TC No:", patient[4]),
                ("Cinsiyet:", patient[5]),
                ("Doğum Tarihi:", patient[6]),
                ("Diyetisyen:", patient[7]),
                ("Ön Tanı:", patient[8]),
                ("Tam Tanı:", patient[9]),
                ("Başlangıç Kilo:", patient[10]),
                ("Hedef Kilo:", patient[11])
            ]
            
            for i, (label, value) in enumerate(patient_info):
                row_frame = tk.Frame(info_body, bg="white")
                row_frame.pack(fill=tk.X, pady=2)
                tk.Label(row_frame, text=label, font=("Arial", 10, "bold"), 
                        bg="white", fg="#333", width=15, anchor="w").pack(side=tk.LEFT)
                tk.Label(row_frame, text=str(value) if value else "-", 
                        bg="white", fg="#333").pack(side=tk.LEFT, padx=10)
            
            # Medikal bilgiler
            if patient[12]:  # medikal_bilgiler
                med_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
                med_frame.pack(fill=tk.BOTH, expand=True, pady=5)
                
                tk.Label(med_frame, text="Medikal Bilgiler", font=("Arial", 12, "bold"), 
                        bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
                
                med_text = tk.Text(med_frame, height=8, wrap=tk.WORD)
                med_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
                med_text.insert("1.0", patient[12])
                med_text.config(state=tk.DISABLED)
            
            # Butonlar
            button_frame = tk.Frame(detail_window, bg="#f0f2f5")
            button_frame.pack(fill=tk.X, padx=10, pady=10)
            
            tk.Button(button_frame, text="Düzenle", bg="#f39c12", fg="white", 
                     relief=tk.FLAT, command=lambda: self.edit_patient(patient_id)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="Diyet Tablosu", bg="#3498db", fg="white", 
                     relief=tk.FLAT, command=lambda: self.show_patient_diet_programs(patient_id)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="Kapat", bg="#95a5a6", fg="white", 
                     relief=tk.FLAT, command=detail_window.destroy).pack(side=tk.RIGHT, padx=5)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta detay yükleme hatası: {e}")
    
    def edit_patient(self, patient_id):
        """Hasta bilgilerini düzenler"""
        # Bu fonksiyon düzenleme formu açacak
        messagebox.showinfo("Bilgi", "Hasta düzenleme özelliği yakında eklenecek!")
    
    def edit_patient_info(self, patient_id):
        """Hasta bilgilerini düzenler"""
        try:
            # Hasta bilgilerini al
            cursor = self.conn.cursor()
            cursor.execute('SELECT * FROM danisanlar WHERE id = ?', (patient_id,))
            patient = cursor.fetchone()
            
            if not patient:
                messagebox.showerror("Hata", "Hasta bulunamadı!")
                return
            
            # Düzenleme penceresi
            edit_window = tk.Toplevel(self.root)
            edit_window.title(f"Hasta Düzenle - {patient[1]} {patient[2]}")
            edit_window.geometry("600x700")
            edit_window.configure(bg="#f0f2f5")
            
            # Başlık
            title_frame = tk.Frame(edit_window, bg="#3498db", height=40)
            title_frame.pack(fill=tk.X)
            tk.Label(title_frame, text=f"Hasta Düzenle - {patient[1]} {patient[2]}", 
                    font=("Arial", 14, "bold"), bg="#3498db", fg="white").pack(pady=10)
            
            # Form alanları
            form_frame = tk.Frame(edit_window, bg="#f0f2f5")
            form_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
            
            # Hasta bilgileri
            patient_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
            patient_frame.pack(fill=tk.X, pady=10)
            tk.Label(patient_frame, text="Hasta Bilgileri", font=("Arial", 12, "bold"), 
                    bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            patient_body = tk.Frame(patient_frame, bg="white")
            patient_body.pack(fill=tk.X, padx=10, pady=10)
            
            # Form alanları oluştur
            self.edit_adi = tk.Entry(patient_body, width=30)
            self.edit_adi.insert(0, patient[1])
            tk.Label(patient_body, text="Ad:", bg="white").grid(row=0, column=0, sticky="w", pady=5)
            self.edit_adi.grid(row=0, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_soyadi = tk.Entry(patient_body, width=30)
            self.edit_soyadi.insert(0, patient[2])
            tk.Label(patient_body, text="Soyad:", bg="white").grid(row=1, column=0, sticky="w", pady=5)
            self.edit_soyadi.grid(row=1, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_telefon = tk.Entry(patient_body, width=30)
            self.edit_telefon.insert(0, patient[3] if patient[3] else "")
            tk.Label(patient_body, text="Telefon:", bg="white").grid(row=2, column=0, sticky="w", pady=5)
            self.edit_telefon.grid(row=2, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_tc = tk.Entry(patient_body, width=30)
            self.edit_tc.insert(0, patient[4] if patient[4] else "")
            tk.Label(patient_body, text="TC No:", bg="white").grid(row=3, column=0, sticky="w", pady=5)
            self.edit_tc.grid(row=3, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_cinsiyet = ttk.Combobox(patient_body, values=["Kadın", "Erkek", "Diğer"], state="readonly")
            self.edit_cinsiyet.set(patient[5] if patient[5] else "")
            tk.Label(patient_body, text="Cinsiyet:", bg="white").grid(row=4, column=0, sticky="w", pady=5)
            self.edit_cinsiyet.grid(row=4, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_dogum = tk.Entry(patient_body, width=30)
            self.edit_dogum.insert(0, patient[6] if patient[6] else "")
            tk.Label(patient_body, text="Doğum Tarihi:", bg="white").grid(row=5, column=0, sticky="w", pady=5)
            self.edit_dogum.grid(row=5, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            # Tanı ve hedefler
            diagnosis_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
            diagnosis_frame.pack(fill=tk.X, pady=10)
            tk.Label(diagnosis_frame, text="Tanı ve Hedefler", font=("Arial", 12, "bold"), 
                    bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            diag_body = tk.Frame(diagnosis_frame, bg="white")
            diag_body.pack(fill=tk.X, padx=10, pady=10)
            
            self.edit_on_tani = ttk.Combobox(diag_body, values=["Seçiniz", "Obezite", "İnsülin Direnci", "Diyabet", "Kilo Fazlalığı"], state="readonly")
            self.edit_on_tani.set(patient[8] if patient[8] else "Seçiniz")
            tk.Label(diag_body, text="Ön Tanı:", bg="white").grid(row=0, column=0, sticky="w", pady=5)
            self.edit_on_tani.grid(row=0, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_tam_tani = tk.Entry(diag_body, width=30)
            self.edit_tam_tani.insert(0, patient[9] if patient[9] else "")
            tk.Label(diag_body, text="Tam Tanı:", bg="white").grid(row=1, column=0, sticky="w", pady=5)
            self.edit_tam_tani.grid(row=1, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_bas_kilo = tk.Entry(diag_body, width=30)
            self.edit_bas_kilo.insert(0, patient[10] if patient[10] else "")
            tk.Label(diag_body, text="Başlangıç Kilo:", bg="white").grid(row=2, column=0, sticky="w", pady=5)
            self.edit_bas_kilo.grid(row=2, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            self.edit_hedef_kilo = tk.Entry(diag_body, width=30)
            self.edit_hedef_kilo.insert(0, patient[11] if patient[11] else "")
            tk.Label(diag_body, text="Hedef Kilo:", bg="white").grid(row=3, column=0, sticky="w", pady=5)
            self.edit_hedef_kilo.grid(row=3, column=1, sticky="ew", pady=5, padx=(10, 0))
            
            # Medikal bilgiler
            med_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
            med_frame.pack(fill=tk.BOTH, expand=True, pady=10)
            tk.Label(med_frame, text="Medikal Bilgiler", font=("Arial", 12, "bold"), 
                    bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            self.edit_medikal = tk.Text(med_frame, height=8, wrap=tk.WORD)
            self.edit_medikal.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
            self.edit_medikal.insert("1.0", patient[12] if patient[12] else "")
            
            # Butonlar
            button_frame = tk.Frame(edit_window, bg="#f0f2f5")
            button_frame.pack(fill=tk.X, padx=20, pady=10)
            
            tk.Button(button_frame, text="Kaydet", bg="#27ae60", fg="white", 
                     relief=tk.FLAT, command=lambda: self.save_patient_edit(patient_id, edit_window)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="İptal", bg="#e74c3c", fg="white", 
                     relief=tk.FLAT, command=edit_window.destroy).pack(side=tk.RIGHT, padx=5)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta düzenleme hatası: {e}")
    
    def save_patient_edit(self, patient_id, window):
        """Hasta düzenleme bilgilerini kaydeder"""
        try:
            # Form verilerini al
            ad = self.edit_adi.get().strip()
            soyad = self.edit_soyadi.get().strip()
            telefon = self.edit_telefon.get().strip()
            tc_no = self.edit_tc.get().strip()
            cinsiyet = self.edit_cinsiyet.get()
            dogum_tarihi = self.edit_dogum.get().strip()
            on_tani = self.edit_on_tani.get()
            tam_tani = self.edit_tam_tani.get().strip()
            baslangic_kilo = self.edit_bas_kilo.get().strip()
            hedef_kilo = self.edit_hedef_kilo.get().strip()
            medikal_bilgiler = self.edit_medikal.get("1.0", tk.END).strip()
            
            # Zorunlu alanları kontrol et
            if not ad or not soyad:
                messagebox.showerror("Hata", "Ad ve soyad alanları zorunludur!")
                return
            
            # Veritabanını güncelle
            cursor = self.conn.cursor()
            cursor.execute('''
                UPDATE danisanlar SET 
                    ad = ?, soyad = ?, telefon = ?, tc_no = ?, cinsiyet = ?, dogum_tarihi = ?,
                    on_tani = ?, tam_tani = ?, baslangic_kilo = ?, hedef_kilo = ?, medikal_bilgiler = ?
                WHERE id = ?
            ''', (ad, soyad, telefon, tc_no, cinsiyet, dogum_tarihi, 
                  on_tani, tam_tani, baslangic_kilo, hedef_kilo, medikal_bilgiler, patient_id))
            
            self.conn.commit()
            messagebox.showinfo("Başarılı", "Hasta bilgileri başarıyla güncellendi!")
            window.destroy()
            
            # Hasta profilini yenile
            self.show_patient_profile(patient_id)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta güncelleme hatası: {e}")
    
    def end_treatment(self, patient_id):
        """Tedaviyi sonlandırır"""
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                UPDATE danisanlar SET durum = 'sonlandirildi' WHERE id = ?
            ''', (patient_id,))
            self.conn.commit()
            messagebox.showinfo("Başarılı", "Tedavi başarıyla sonlandırıldı!")
            
            # Devam eden danışanlar sayfasına yönlendir
            self.show_ongoing_patients()
            
        except Exception as e:
            messagebox.showerror("Hata", f"Tedavi sonlandırma hatası: {e}")
    
    def go_to_accounting(self, patient_id):
        """Muhasebe sayfasına yönlendirir"""
        messagebox.showinfo("Bilgi", "Muhasebe modülü yakında eklenecek!")
    
    def take_payment(self, patient_id):
        """Ödeme alma işlemi"""
        messagebox.showinfo("Bilgi", "Ödeme alma modülü yakında eklenecek!")
    
    # SMS ayarları fonksiyonları kaldırıldı
    
    def show_medikal_detail(self, medikal_text):
        """Medikal bilgileri büyük pencerede gösterir"""
        if not medikal_text:
            messagebox.showinfo("Bilgi", "Medikal bilgi bulunmuyor!")
            return
            
        detail_window = tk.Toplevel(self.root)
        detail_window.title("Medikal Bilgiler")
        detail_window.geometry("600x400")
        detail_window.configure(bg="#f0f2f5")
        
        # Başlık
        title_frame = tk.Frame(detail_window, bg="#3498db", height=40)
        title_frame.pack(fill=tk.X)
        tk.Label(title_frame, text="Medikal Bilgiler", font=("Arial", 14, "bold"), 
                bg="#3498db", fg="white").pack(pady=10)
        
        # İçerik
        text_frame = tk.Frame(detail_window, bg="#f0f2f5")
        text_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        text_widget = tk.Text(text_frame, wrap=tk.WORD, font=("Arial", 11))
        text_widget.pack(fill=tk.BOTH, expand=True)
        text_widget.insert("1.0", medikal_text)
        text_widget.config(state=tk.DISABLED)
        
        # Kapat butonu
        tk.Button(detail_window, text="Kapat", bg="#95a5a6", fg="white", 
                 relief=tk.FLAT, command=detail_window.destroy).pack(pady=10)
    
    # SMS raporları kaldırıldı
    
    def show_diet_program_form(self):
        """Diyet programı oluşturma formunu gösterir"""
        self.clear_page()
        
        # Başlık ve geri butonu
        title_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=5)
        tk.Label(title_frame, text="Yeni Diyet Programı", font=("Arial", 14, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT)
        
        back_button = tk.Button(title_frame, text="Geri", bg="#95a5a6", fg="white", 
                               relief=tk.FLAT, command=self.show_plans)
        back_button.pack(side=tk.RIGHT, padx=5)
        
        separator = ttk.Separator(self.page_frame, orient="horizontal")
        separator.pack(fill=tk.X, pady=5)
        
        # İçerik konteyneri: Sol tarafta form, sağda mevcut programlar
        container = tk.Frame(self.page_frame, bg="#f0f2f5")
        container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        left_container = tk.Frame(container, bg="#f0f2f5")
        left_container.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        right_container = tk.Frame(container, bg="#f0f2f5", width=320)
        right_container.pack(side=tk.RIGHT, fill=tk.Y)
        right_container.pack_propagate(False)
        
        # Sol taraf için kaydırılabilir alan
        left_scroll, left_inner = self.create_scrollable_container(left_container)
        left_scroll.pack(fill=tk.BOTH, expand=True)
        
        # Ana form çerçevesi
        form_frame = tk.Frame(left_inner, bg="#f0f2f5")
        form_frame.pack(fill=tk.BOTH, expand=True)
        
        # Program Tarihi ve Hasta Seçimi bölümü
        date_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
        date_frame.pack(fill=tk.X, pady=5)
        
        date_header = tk.Frame(date_frame, bg="#f0f2f5")
        date_header.pack(fill=tk.X)
        tk.Label(date_header, text="Program Bilgileri", font=("Arial", 12, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT, padx=10, pady=5)
        
        date_body = tk.Frame(date_frame, bg="white")
        date_body.pack(fill=tk.X, padx=10, pady=10)
        
        # Sol taraf - Tarih
        left_info = tk.Frame(date_body, bg="white")
        left_info.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        tk.Label(left_info, text="Tarih:", bg="white", fg="#333").pack(side=tk.LEFT)
        self.program_tarihi = tk.Entry(left_info, width=15)
        self.program_tarihi.insert(0, datetime.now().strftime("%d/%m/%Y"))
        self.program_tarihi.pack(side=tk.LEFT, padx=10)
        
        # Sağ taraf - Hasta Seçimi
        right_info = tk.Frame(date_body, bg="white")
        right_info.pack(side=tk.RIGHT, fill=tk.X, expand=True)
        
        tk.Label(right_info, text="Hasta:", bg="white", fg="#333").pack(side=tk.LEFT)
        
        # Hasta listesini al
        try:
            cursor = self.conn.cursor()
            cursor.execute('SELECT id, ad, soyad FROM danisanlar WHERE durum = "aktif" ORDER BY ad, soyad')
            patients = cursor.fetchall()
            
            patient_names = [f"{p[1]} {p[2]}" for p in patients]
            patient_ids = [p[0] for p in patients]
            
            self.selected_patient_var = tk.StringVar()
            self.patient_dropdown = ttk.Combobox(right_info, textvariable=self.selected_patient_var, 
                                               values=patient_names, state="readonly", width=25)
            self.patient_dropdown.pack(side=tk.LEFT, padx=10)
            
            # Hasta ID'lerini sakla
            self.patient_id_mapping = dict(zip(patient_names, patient_ids))
            
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta listesi yükleme hatası: {e}")
            self.patient_dropdown = None
        
        # Program Bilgileri bölümü
        program_info_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
        program_info_frame.pack(fill=tk.X, pady=5)
        
        program_info_header = tk.Frame(program_info_frame, bg="#f0f2f5")
        program_info_header.pack(fill=tk.X)
        tk.Label(program_info_header, text="Program Bilgileri", font=("Arial", 12, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT, padx=10, pady=5)
        
        program_info_body = tk.Frame(program_info_frame, bg="white")
        program_info_body.pack(fill=tk.X, padx=10, pady=10)
        
        # Program tarihi
        date_frame = tk.Frame(program_info_body, bg="white")
        date_frame.pack(fill=tk.X, pady=5)
        tk.Label(date_frame, text="Program Tarihi:", bg="white", fg="#333").pack(side=tk.LEFT)
        self.program_tarihi = tk.Entry(date_frame, font=("Arial", 11), width=20)
        self.program_tarihi.pack(side=tk.LEFT, padx=10)
        self.program_tarihi.insert(0, datetime.now().strftime("%d/%m/%Y"))
        
        # Not bölümü kaldırıldı
        
        # Kahvaltı bölümü
        breakfast_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
        breakfast_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        breakfast_header = tk.Frame(breakfast_frame, bg="#f0f2f5")
        breakfast_header.pack(fill=tk.X)
        tk.Label(breakfast_header, text="Kahvaltı", font=("Arial", 12, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT, padx=10, pady=5)
        tk.Button(breakfast_header, text="Ekle", bg="#27ae60", fg="white", relief=tk.FLAT, width=6,
                 command=lambda: self.add_text_line(self.kahvalti_text)).pack(side=tk.RIGHT, padx=8, pady=5)
        
        breakfast_body = tk.Frame(breakfast_frame, bg="white")
        breakfast_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Kahvaltı toolbar kaldırıldı
        
        # Kahvaltı metin alanı ve kalori seçimi
        text_calorie_frame = tk.Frame(breakfast_body, bg="white")
        text_calorie_frame.pack(fill=tk.BOTH, expand=True)
        
        self.kahvalti_text = tk.Text(text_calorie_frame, wrap=tk.WORD, font=("Arial", 11))
        self.kahvalti_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        self.kahvalti_text.insert("1.0", "Kahvaltı Öğün Programını Yazınız...")
        
        # Kalori seçimi
        calorie_frame = tk.Frame(text_calorie_frame, bg="white", width=200)
        calorie_frame.pack(side=tk.RIGHT, fill=tk.Y)
        calorie_frame.pack_propagate(False)
        
        tk.Label(calorie_frame, text="Kalori Seçimi:", bg="white", fg="#333").pack(pady=5)
        self.kahvalti_kalori = ttk.Combobox(calorie_frame, values=[
            "1400 KCAL", "1500 KCAL", "1600 KCAL", "1700 KCAL", "1800 KCAL", "1900 KCAL"
        ], state="readonly", width=15)
        self.kahvalti_kalori.set("1700 KCAL")
        self.kahvalti_kalori.pack(pady=5)
        
        # Ara Öğün bölümü
        snack_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
        snack_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        snack_header = tk.Frame(snack_frame, bg="#f0f2f5")
        snack_header.pack(fill=tk.X)
        tk.Label(snack_header, text="Ara Öğün", font=("Arial", 12, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT, padx=10, pady=5)
        tk.Button(snack_header, text="Ekle", bg="#27ae60", fg="white", relief=tk.FLAT, width=6,
                 command=lambda: self.add_text_line(self.ara_ogun_text)).pack(side=tk.RIGHT, padx=8, pady=5)
        
        snack_body = tk.Frame(snack_frame, bg="white")
        snack_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Ara öğün toolbar kaldırıldı
        
        # Ara öğün metin alanı ve kalori seçimi
        snack_text_calorie_frame = tk.Frame(snack_body, bg="white")
        snack_text_calorie_frame.pack(fill=tk.BOTH, expand=True)
        
        self.ara_ogun_text = tk.Text(snack_text_calorie_frame, wrap=tk.WORD, font=("Arial", 11))
        self.ara_ogun_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        self.ara_ogun_text.insert("1.0", "Ara Öğün Programını Yazınız...")
        
        # Ara öğün kalori seçimi
        snack_calorie_frame = tk.Frame(snack_text_calorie_frame, bg="white", width=200)
        snack_calorie_frame.pack(side=tk.RIGHT, fill=tk.Y)
        snack_calorie_frame.pack_propagate(False)
        
        tk.Label(snack_calorie_frame, text="Kalori Seçimi:", bg="white", fg="#333").pack(pady=5)
        self.ara_ogun_kalori = ttk.Combobox(snack_calorie_frame, values=[
            "200 KCAL", "300 KCAL", "400 KCAL", "500 KCAL", "600 KCAL"
        ], state="readonly", width=15)
        self.ara_ogun_kalori.set("300 KCAL")
        self.ara_ogun_kalori.pack(pady=5)
        
        # Öğle Yemeği bölümü
        lunch_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
        lunch_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        lunch_header = tk.Frame(lunch_frame, bg="#f0f2f5")
        lunch_header.pack(fill=tk.X)
        tk.Label(lunch_header, text="Öğle Yemeği", font=("Arial", 12, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT, padx=10, pady=5)
        tk.Button(lunch_header, text="Ekle", bg="#27ae60", fg="white", relief=tk.FLAT, width=6,
                 command=lambda: self.add_text_line(self.ogle_text)).pack(side=tk.RIGHT, padx=8, pady=5)
        
        lunch_body = tk.Frame(lunch_frame, bg="white")
        lunch_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Öğle yemeği metin alanı ve kalori seçimi
        lunch_text_calorie_frame = tk.Frame(lunch_body, bg="white")
        lunch_text_calorie_frame.pack(fill=tk.BOTH, expand=True)
        
        self.ogle_text = tk.Text(lunch_text_calorie_frame, wrap=tk.WORD, font=("Arial", 11))
        self.ogle_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        self.ogle_text.insert("1.0", "Öğle Yemeği Programını Yazınız...")
        
        lunch_calorie_frame = tk.Frame(lunch_text_calorie_frame, bg="white", width=200)
        lunch_calorie_frame.pack(side=tk.RIGHT, fill=tk.Y)
        lunch_calorie_frame.pack_propagate(False)
        tk.Label(lunch_calorie_frame, text="Kalori Seçimi:", bg="white", fg="#333").pack(pady=5)
        self.ogle_kalori = ttk.Combobox(lunch_calorie_frame, values=[
            "1400 KCAL", "1500 KCAL", "1600 KCAL", "1700 KCAL", "1800 KCAL", "1900 KCAL"
        ], state="readonly", width=15)
        self.ogle_kalori.set("1700 KCAL")
        self.ogle_kalori.pack(pady=5)
        
        # Akşam Yemeği bölümü
        dinner_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID)
        dinner_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        dinner_header = tk.Frame(dinner_frame, bg="#f0f2f5")
        dinner_header.pack(fill=tk.X)
        tk.Label(dinner_header, text="Akşam Yemeği", font=("Arial", 12, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT, padx=10, pady=5)
        tk.Button(dinner_header, text="Ekle", bg="#27ae60", fg="white", relief=tk.FLAT, width=6,
                 command=lambda: self.add_text_line(self.aksam_text)).pack(side=tk.RIGHT, padx=8, pady=5)
        
        dinner_body = tk.Frame(dinner_frame, bg="white")
        dinner_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Akşam yemeği metin alanı ve kalori seçimi
        dinner_text_calorie_frame = tk.Frame(dinner_body, bg="white")
        dinner_text_calorie_frame.pack(fill=tk.BOTH, expand=True)
        
        self.aksam_text = tk.Text(dinner_text_calorie_frame, wrap=tk.WORD, font=("Arial", 11))
        self.aksam_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        self.aksam_text.insert("1.0", "Akşam Yemeği Programını Yazınız...")
        
        dinner_calorie_frame = tk.Frame(dinner_text_calorie_frame, bg="white", width=200)
        dinner_calorie_frame.pack(side=tk.RIGHT, fill=tk.Y)
        dinner_calorie_frame.pack_propagate(False)
        tk.Label(dinner_calorie_frame, text="Kalori Seçimi:", bg="white", fg="#333").pack(pady=5)
        self.aksam_kalori = ttk.Combobox(dinner_calorie_frame, values=[
            "1400 KCAL", "1500 KCAL", "1600 KCAL", "1700 KCAL", "1800 KCAL", "1900 KCAL"
        ], state="readonly", width=15)
        self.aksam_kalori.set("1700 KCAL")
        self.aksam_kalori.pack(pady=5)
        
        # Alt butonlar
        button_frame = tk.Frame(form_frame, bg="#f0f2f5")
        button_frame.pack(fill=tk.X, pady=10)
        
        tk.Button(button_frame, text="İptal", bg="#95a5a6", fg="white", 
                 relief=tk.FLAT, command=self.show_plans).pack(side=tk.RIGHT, padx=5)
        tk.Button(button_frame, text="Kaydet", bg="#27ae60", fg="white", 
                 relief=tk.FLAT, command=self.save_diet_program).pack(side=tk.RIGHT, padx=5)
        
        # Sağ panel: Mevcut diyet programları (son 10 kayıt)
        self.render_recent_programs_sidebar(right_container)
    
    
    def save_diet_program(self):
        """Diyet programını veritabanına kaydeder"""
        try:
            # Eğer belirli bir hasta için program oluşturuluyorsa
            if hasattr(self, 'selected_patient_id') and self.selected_patient_id:
                patient_id = self.selected_patient_id
                self.selected_patient_id = None  # Temizle
            else:
                # Dropdown'dan hasta seçimi
                if not self.patient_dropdown or not self.selected_patient_var.get():
                    messagebox.showerror("Hata", "Lütfen bir hasta seçin!")
                    return
                
                selected_patient_name = self.selected_patient_var.get()
                patient_id = self.patient_id_mapping.get(selected_patient_name)
                
                if not patient_id:
                    messagebox.showerror("Hata", "Seçilen hasta bulunamadı!")
                    return
            
            # Doğrudan kaydet
            self.save_program_data(patient_id)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Diyet programı kaydetme hatası: {e}")
    
    def save_program_data(self, patient_id):
        """Program verilerini veritabanına kaydeder"""
        try:
            # Form verilerini al
            program_tarihi = self.program_tarihi.get().strip()
            genel_not = self.genel_not.get("1.0", tk.END).strip()
            kahvalti_programi = self.kahvalti_text.get("1.0", tk.END).strip()
            kahvalti_kalori_text = self.kahvalti_kalori.get()
            
            # Öğle ve akşam yemeği bilgilerini al
            ogle_programi = self.ogle_text.get("1.0", tk.END).strip()
            ogle_kalori_text = self.ogle_kalori.get()
            aksam_programi = self.aksam_text.get("1.0", tk.END).strip()
            aksam_kalori_text = self.aksam_kalori.get()
            
            # Ara öğün bilgilerini al (eğer varsa)
            ara_ogun_programi = ""
            ara_ogun_kalori_text = "0 KCAL"
            if hasattr(self, 'ara_ogun_text') and hasattr(self, 'ara_ogun_kalori'):
                ara_ogun_programi = self.ara_ogun_text.get("1.0", tk.END).strip()
                ara_ogun_kalori_text = self.ara_ogun_kalori.get()
            
            # Kalori değerlerini sayıya çevir
            kahvalti_kalori = int(kahvalti_kalori_text.split()[0])
            ogle_kalori = int(ogle_kalori_text.split()[0])
            aksam_kalori = int(aksam_kalori_text.split()[0])
            ara_ogun_kalori = int(ara_ogun_kalori_text.split()[0]) if ara_ogun_kalori_text else 0
            
            # Mevcut diyet programlarını kontrol et
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT id, kahvalti_programi, ara_ogun_programi 
                FROM diyet_programlari 
                WHERE danisan_id = ? 
                ORDER BY olusturma_tarihi DESC LIMIT 1
            ''', (patient_id,))
            existing_program = cursor.fetchone()
            
            # Veritabanı tablosunda öğle ve akşam yemeği sütunlarının varlığını kontrol et
            cursor.execute("PRAGMA table_info(diyet_programlari)")
            columns = [column[1] for column in cursor.fetchall()]
            
            # Eğer sütunlar yoksa ekle
            if "ogle_programi" not in columns:
                cursor.execute("ALTER TABLE diyet_programlari ADD COLUMN ogle_programi TEXT")
            if "ogle_kalori" not in columns:
                cursor.execute("ALTER TABLE diyet_programlari ADD COLUMN ogle_kalori INTEGER DEFAULT 0")
            if "aksam_programi" not in columns:
                cursor.execute("ALTER TABLE diyet_programlari ADD COLUMN aksam_programi TEXT")
            if "aksam_kalori" not in columns:
                cursor.execute("ALTER TABLE diyet_programlari ADD COLUMN aksam_kalori INTEGER DEFAULT 0")
            
            # Eğer mevcut program varsa ve kullanıcı onaylarsa, yeni planı mevcut programa ekle
            if existing_program:
                answer = messagebox.askyesno("Mevcut Program", 
                    "Bu hasta için mevcut bir diyet programı bulundu. Yeni planı mevcut programa eklemek ister misiniz?")
                if answer:
                    # Mevcut programa ekle
                    updated_kahvalti = existing_program[1] + "\n\n--- YENİ PLAN ---\n" + kahvalti_programi
                    updated_ara_ogun = existing_program[2] + "\n\n--- YENİ PLAN ---\n" + ara_ogun_programi
                    
                    # Öğle ve akşam yemeği bilgilerini güncelle
                    cursor.execute('''
                        UPDATE diyet_programlari 
                        SET kahvalti_programi = ?, ara_ogun_programi = ?, program_tarihi = ?,
                        ogle_programi = ?, ogle_kalori = ?, aksam_programi = ?, aksam_kalori = ?
                        WHERE id = ?
                    ''', (updated_kahvalti, updated_ara_ogun, program_tarihi, 
                          ogle_programi, ogle_kalori, aksam_programi, aksam_kalori,
                          existing_program[0]))
                    
                    self.conn.commit()
                    
                    # Hasta bilgilerini al
                    cursor.execute('SELECT ad, soyad FROM danisanlar WHERE id = ?', (patient_id,))
                    patient = cursor.fetchone()
                    
                    messagebox.showinfo("Başarılı", f"Diyet programı {patient[0]} {patient[1]} için başarıyla güncellendi!")
                    if getattr(self, 'inline_mode', False):
                        # Inline modda kal, sayfayı yeniden çizme
                        pass
                    else:
                        self.show_plans()
                    return
            
            # Yeni program oluştur
            cursor.execute('''
                INSERT INTO diyet_programlari 
                (danisan_id, program_tarihi, genel_not, kahvalti_programi, kahvalti_kalori, 
                 ara_ogun_programi, ara_ogun_kalori, ogle_programi, ogle_kalori,
                 aksam_programi, aksam_kalori, olusturma_tarihi)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (patient_id, program_tarihi, genel_not, kahvalti_programi, 
                  kahvalti_kalori, ara_ogun_programi, ara_ogun_kalori, 
                  ogle_programi, ogle_kalori, aksam_programi, aksam_kalori,
                  datetime.now().strftime("%Y-%m-%d %H:%M")))
            
            self.conn.commit()
            
            # Hasta bilgilerini al
            cursor.execute('SELECT ad, soyad FROM danisanlar WHERE id = ?', (patient_id,))
            patient = cursor.fetchone()
            
            messagebox.showinfo("Başarılı", f"Diyet programı {patient[0]} {patient[1]} için başarıyla kaydedildi!")
            if getattr(self, 'inline_mode', False):
                # Inline modda kal, sayfayı yeniden çizme
                pass
            else:
                self.show_plans()
            
        except Exception as e:
            messagebox.showerror("Hata", f"Program kaydetme hatası: {e}")
    
    def show_existing_diet_programs(self):
        """Mevcut diyet programlarını listeler"""
        self.clear_page()
        
        # Başlık
        title_frame = tk.Frame(self.page_frame, bg="#f0f2f5")
        title_frame.pack(fill=tk.X, pady=5)
        tk.Label(title_frame, text="Mevcut Diyet Programları", font=("Arial", 14, "bold"), 
                bg="#f0f2f5", fg="#333").pack(side=tk.LEFT)
        
        back_button = tk.Button(title_frame, text="Geri", bg="#95a5a6", fg="white", 
                               relief=tk.FLAT, command=self.show_plans)
        back_button.pack(side=tk.RIGHT, padx=5)
        
        separator = ttk.Separator(self.page_frame, orient="horizontal")
        separator.pack(fill=tk.X, pady=5)
        
        # Kaydırılabilir program listesi
        outer, inner = self.create_scrollable_container(self.page_frame)
        outer.pack(fill=tk.BOTH, expand=True)
        list_frame = tk.Frame(inner, bg="white", bd=1, relief=tk.SOLID)
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        # Başlık satırı
        header_frame = tk.Frame(list_frame, bg="#f0f2f5")
        header_frame.pack(fill=tk.X)
        header_frame.grid_columnconfigure(0, weight=1)
        header_frame.grid_columnconfigure(1, weight=2)
        header_frame.grid_columnconfigure(2, weight=1)
        header_frame.grid_columnconfigure(3, weight=1)
        header_frame.grid_columnconfigure(4, weight=1)
        
        headers = ["ID", "Hasta", "Program Tarihi", "Kahvaltı Kalori", "İşlemler"]
        for i, header in enumerate(headers):
            tk.Label(header_frame, text=header, font=("Arial", 10, "bold"), 
                    bg="#f0f2f5", fg="#333").grid(row=0, column=i, padx=5, pady=5, sticky="w")
        
        # Veritabanından programları çek
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT dp.id, d.ad, d.soyad, dp.program_tarihi, dp.kahvalti_kalori
                FROM diyet_programlari dp
                JOIN danisanlar d ON dp.danisan_id = d.id
                ORDER BY dp.olusturma_tarihi DESC
            ''')
            programs = cursor.fetchall()
            
            # Program satırları
            for row_idx, program in enumerate(programs):
                row_frame = tk.Frame(list_frame, bg="white")
                row_frame.pack(fill=tk.X)
                row_frame.grid_columnconfigure(0, weight=1)
                row_frame.grid_columnconfigure(1, weight=2)
                row_frame.grid_columnconfigure(2, weight=1)
                row_frame.grid_columnconfigure(3, weight=1)
                row_frame.grid_columnconfigure(4, weight=1)
                
                # Program bilgilerini göster
                tk.Label(row_frame, text=str(program[0]), bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=0, padx=5, pady=3, sticky="ew")
                
                tk.Label(row_frame, text=f"{program[1]} {program[2]}", bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=1, padx=5, pady=3, sticky="ew")
                
                tk.Label(row_frame, text=program[3], bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=2, padx=5, pady=3, sticky="ew")
                
                tk.Label(row_frame, text=f"{program[4]} KCAL", bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=3, padx=5, pady=3, sticky="ew")
                
                # İşlemler butonu
                action_button = tk.Button(row_frame, text="Detay", bg="#3498db", fg="white", 
                                        relief=tk.FLAT, width=8,
                                        command=lambda p_id=program[0]: self.show_diet_program_detail(p_id))
                action_button.grid(row=row_idx, column=4, padx=5, pady=3)
                
        except Exception as e:
            messagebox.showerror("Hata", f"Diyet programları yükleme hatası: {e}")

    def render_existing_diet_programs(self, parent):
        """Mevcut diyet programlarını (inline) gösterir"""
        list_frame = tk.Frame(parent, bg="white", bd=1, relief=tk.SOLID)
        list_frame.pack(fill=tk.BOTH, expand=True)
        header_frame = tk.Frame(list_frame, bg="#f0f2f5")
        header_frame.pack(fill=tk.X)
        header_frame.grid_columnconfigure(0, weight=1)
        header_frame.grid_columnconfigure(1, weight=2)
        header_frame.grid_columnconfigure(2, weight=1)
        header_frame.grid_columnconfigure(3, weight=1)
        header_frame.grid_columnconfigure(4, weight=1)
        headers = ["ID", "Hasta", "Program Tarihi", "Kahvaltı Kalori", "İşlemler"]
        for i, header in enumerate(headers):
            tk.Label(header_frame, text=header, font=("Arial", 10, "bold"), 
                    bg="#f0f2f5", fg="#333").grid(row=0, column=i, padx=5, pady=5, sticky="w")
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT dp.id, d.ad, d.soyad, dp.program_tarihi, dp.kahvalti_kalori
                FROM diyet_programlari dp
                JOIN danisanlar d ON dp.danisan_id = d.id
                ORDER BY dp.olusturma_tarihi DESC
            ''')
            programs = cursor.fetchall()
            for row_idx, program in enumerate(programs):
                row_frame = tk.Frame(list_frame, bg="white")
                row_frame.pack(fill=tk.X)
                row_frame.grid_columnconfigure(0, weight=1)
                row_frame.grid_columnconfigure(1, weight=2)
                row_frame.grid_columnconfigure(2, weight=1)
                row_frame.grid_columnconfigure(3, weight=1)
                row_frame.grid_columnconfigure(4, weight=1)
                tk.Label(row_frame, text=str(program[0]), bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=0, padx=5, pady=3, sticky="ew")
                tk.Label(row_frame, text=f"{program[1]} {program[2]}", bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=1, padx=5, pady=3, sticky="ew")
                tk.Label(row_frame, text=program[3], bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=2, padx=5, pady=3, sticky="ew")
                tk.Label(row_frame, text=f"{program[4]} KCAL", bg="white", fg="#333", 
                        anchor="w").grid(row=row_idx, column=3, padx=5, pady=3, sticky="ew")
                tk.Button(row_frame, text="Detay", bg="#3498db", fg="white", 
                        relief=tk.FLAT, width=8,
                        command=lambda p_id=program[0]: self.show_diet_program_detail(p_id)).grid(row=row_idx, column=4, padx=5, pady=3)
        except Exception as e:
            messagebox.showerror("Hata", f"Diyet programları yükleme hatası: {e}")

    def render_diet_program_form(self, parent):
        """Diyet programı formunu (inline) gösterir - 1. fotoğrafa benzer temiz tasarım"""
        # Ana içerik alanı - 1. fotoğraftaki gibi beyaz arka plan
        main_content = tk.Frame(parent, bg="white")
        main_content.pack(fill=tk.BOTH, expand=True)
        
        # Sayfa başlığı - 1. fotoğraftaki gibi büyük ve temiz
        title_frame = tk.Frame(main_content, bg="white")
        title_frame.pack(fill=tk.X, pady=20, padx=30)
        
        title_label = tk.Label(title_frame, text="Diyet Programı", 
                              font=("Arial", 24, "bold"), 
                              bg="white", fg="#2c3e50")
        title_label.pack(side=tk.LEFT)
        
        
        # Ana çerçeveyi kaydırılabilir yapmak için canvas kullanıyoruz
        main_canvas = tk.Canvas(main_content, bg="white")
        scrollbar = ttk.Scrollbar(main_content, orient="vertical", command=main_canvas.yview)
        scrollable_frame = tk.Frame(main_canvas, bg="white")
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: main_canvas.configure(scrollregion=main_canvas.bbox("all"))
        )
        
        window_id = main_canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        # İç çerçevenin genişliğini kanvas genişliğine eşitle (yatayda tam genişlik)
        main_canvas.bind("<Configure>", lambda e, wid=window_id: main_canvas.itemconfigure(wid, width=e.width))
        main_canvas.configure(yscrollcommand=scrollbar.set)
        
        main_canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Fare tekerleği ile kaydırma
        def _on_mousewheel(event):
            try:
                main_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
            except tk.TclError:
                # Canvas destroyed, ignore
                pass
        
        def bind_mousewheel(event):
            main_canvas.bind_all("<MouseWheel>", _on_mousewheel)
        
        def unbind_mousewheel(event):
            main_canvas.unbind_all("<MouseWheel>")
        
        main_canvas.bind("<Enter>", bind_mousewheel)
        main_canvas.bind("<Leave>", unbind_mousewheel)
        
        form_frame = tk.Frame(scrollable_frame, bg="white")
        form_frame.pack(fill=tk.BOTH, expand=True, padx=30, pady=20)
        
        # Program Bilgileri kartı - 1. fotoğraftaki gibi modern tasarım
        date_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID, height=120)
        date_frame.pack(fill=tk.X, pady=(0, 15))
        date_frame.pack_propagate(False)
        
        # Kart başlığı - 1. fotoğraftaki gibi gri arka plan
        date_header = tk.Frame(date_frame, bg="#f8f9fa", height=40)
        date_header.pack(fill=tk.X)
        date_header.pack_propagate(False)
        
        # Başlık metni
        tk.Label(date_header, text="Program Bilgileri", font=("Arial", 12, "bold"), 
                bg="#f8f9fa", fg="#2c3e50").pack(side=tk.LEFT, padx=15, pady=10)
        
        # Kart içeriği
        date_body = tk.Frame(date_frame, bg="white")
        date_body.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        # Sol taraf - Tarih
        left_info = tk.Frame(date_body, bg="white")
        left_info.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        tk.Label(left_info, text="Tarih:", font=("Arial", 11), bg="white", fg="#2c3e50").pack(side=tk.LEFT)
        self.program_tarihi = tk.Entry(left_info, width=15, font=("Arial", 11), 
                                      relief=tk.SOLID, bd=1)
        self.program_tarihi.insert(0, datetime.now().strftime("%d/%m/%Y"))
        self.program_tarihi.pack(side=tk.LEFT, padx=(10, 0))
        
        # Sağ taraf - Hasta seçimi
        right_info = tk.Frame(date_body, bg="white")
        right_info.pack(side=tk.RIGHT, fill=tk.X, expand=True)
        
        tk.Label(right_info, text="Hasta:", font=("Arial", 11), bg="white", fg="#2c3e50").pack(side=tk.LEFT)
        try:
            cursor = self.conn.cursor()
            cursor.execute('SELECT id, ad, soyad FROM danisanlar WHERE durum = "aktif" ORDER BY ad, soyad')
            patients = cursor.fetchall()
            patient_names = [f"{p[1]} {p[2]}" for p in patients]
            patient_ids = [p[0] for p in patients]
            self.selected_patient_var = tk.StringVar()
            self.patient_dropdown = ttk.Combobox(right_info, textvariable=self.selected_patient_var, 
                                               values=patient_names, state="readonly", width=25,
                                               font=("Arial", 11))
            self.patient_dropdown.pack(side=tk.LEFT, padx=(10, 0))
            self.patient_id_mapping = dict(zip(patient_names, patient_ids))
        except Exception as e:
            messagebox.showerror("Hata", f"Hasta listesi yükleme hatası: {e}")
            self.patient_dropdown = None
        # Not kartı - 1. fotoğraftaki gibi modern tasarım
        note_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID, height=140)
        note_frame.pack(fill=tk.X, pady=(0, 15))
        note_frame.pack_propagate(False)
        
        # Kart başlığı
        note_header = tk.Frame(note_frame, bg="#f8f9fa", height=40)
        note_header.pack(fill=tk.X)
        note_header.pack_propagate(False)
        
        tk.Label(note_header, text="Not", font=("Arial", 12, "bold"), 
                bg="#f8f9fa", fg="#2c3e50").pack(side=tk.LEFT, padx=15, pady=10)
        
        # Kart içeriği
        note_body = tk.Frame(note_frame, bg="white")
        note_body.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        tk.Label(note_body, text="Not:", font=("Arial", 11), bg="white", fg="#2c3e50").pack(anchor="w")
        self.genel_not = tk.Text(note_body, height=3, wrap=tk.WORD, font=("Arial", 11),
                                relief=tk.SOLID, bd=1)
        self.genel_not.pack(fill=tk.X, pady=(5, 0))
        self.genel_not.insert("1.0", "Kendinize hatırlatma notu yazabilirsiniz...")
        
        # Kahvaltı kartı - 1. fotoğraftaki gibi modern tasarım
        breakfast_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID, height=200)
        breakfast_frame.pack(fill=tk.X, pady=(0, 15))
        breakfast_frame.pack_propagate(False)
        
        # Kart başlığı
        breakfast_header = tk.Frame(breakfast_frame, bg="#f8f9fa", height=40)
        breakfast_header.pack(fill=tk.X)
        breakfast_header.pack_propagate(False)
        
        tk.Label(breakfast_header, text="Kahvaltı", font=("Arial", 12, "bold"), 
                bg="#f8f9fa", fg="#2c3e50").pack(side=tk.LEFT, padx=15, pady=10)
        
        # Kart içeriği
        breakfast_body = tk.Frame(breakfast_frame, bg="white")
        breakfast_body.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        # Kalori seçimi - 1. fotoğraftaki gibi sol tarafta
        calorie_frame = tk.Frame(breakfast_body, bg="white")
        calorie_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(calorie_frame, text="Kalori Seçimi:", font=("Arial", 11), bg="white", fg="#2c3e50").pack(side=tk.LEFT)
        self.kahvalti_kalori = ttk.Combobox(calorie_frame, values=[
            "1000 KCAL", "1200 KCAL", "1500 KCAL", "1800 KCAL", "2000 KCAL", "2200 KCAL", "2500 KCAL"
        ], state="readonly", width=15, font=("Arial", 11))
        self.kahvalti_kalori.current(2)  # Varsayılan 1500 KCAL
        self.kahvalti_kalori.pack(side=tk.LEFT, padx=(10, 0))
        
        # Program yazma alanı
        program_frame = tk.Frame(breakfast_body, bg="white")
        program_frame.pack(fill=tk.BOTH, expand=True)
        
        tk.Label(program_frame, text="Kahvaltı Programı:", font=("Arial", 11), bg="white", fg="#2c3e50").pack(anchor="w")
        self.kahvalti_text = tk.Text(program_frame, height=5, wrap=tk.WORD, font=("Arial", 11),
                                    relief=tk.SOLID, bd=1)
        self.kahvalti_text.pack(fill=tk.BOTH, expand=True, pady=(5, 0))
        
        
        
        # Öğle Yemeği kartı - 1. fotoğraftaki gibi modern tasarım
        lunch_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID, height=200)
        lunch_frame.pack(fill=tk.X, pady=(0, 15))
        lunch_frame.pack_propagate(False)
        
        # Kart başlığı
        lunch_header = tk.Frame(lunch_frame, bg="#f8f9fa", height=40)
        lunch_header.pack(fill=tk.X)
        lunch_header.pack_propagate(False)
        
        tk.Label(lunch_header, text="Öğle Yemeği", font=("Arial", 12, "bold"), 
                bg="#f8f9fa", fg="#2c3e50").pack(side=tk.LEFT, padx=15, pady=10)
        
        # Kart içeriği - 1. fotoğraftaki gibi yan yana düzen
        lunch_body = tk.Frame(lunch_frame, bg="white")
        lunch_body.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        # Sol taraf - Program yazma alanı
        lunch_text_frame = tk.Frame(lunch_body, bg="white")
        lunch_text_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 15))
        
        self.ogle_text = tk.Text(lunch_text_frame, wrap=tk.WORD, font=("Arial", 11), height=5,
                                relief=tk.SOLID, bd=1)
        self.ogle_text.pack(fill=tk.BOTH, expand=True)
        self.ogle_text.insert("1.0", "Öğle Yemeği Programını Yazınız...")
        
        # Sağ taraf - Kalori seçimi
        lunch_calorie_frame = tk.Frame(lunch_body, bg="white", width=200)
        lunch_calorie_frame.pack(side=tk.RIGHT, fill=tk.Y)
        lunch_calorie_frame.pack_propagate(False)
        
        tk.Label(lunch_calorie_frame, text="Kalori Seçimi:", font=("Arial", 11), 
                bg="white", fg="#2c3e50").pack(pady=(0, 5))
        self.ogle_kalori = ttk.Combobox(lunch_calorie_frame, values=[
            "1400 KCAL", "1500 KCAL", "1600 KCAL", "1700 KCAL", "1800 KCAL", "1900 KCAL"
        ], state="readonly", width=15, font=("Arial", 11))
        self.ogle_kalori.set("1700 KCAL")
        self.ogle_kalori.pack()
        
        # Akşam Yemeği kartı - 1. fotoğraftaki gibi modern tasarım
        dinner_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID, height=200)
        dinner_frame.pack(fill=tk.X, pady=(0, 15))
        dinner_frame.pack_propagate(False)
        
        # Kart başlığı
        dinner_header = tk.Frame(dinner_frame, bg="#f8f9fa", height=40)
        dinner_header.pack(fill=tk.X)
        dinner_header.pack_propagate(False)
        
        tk.Label(dinner_header, text="Akşam Yemeği", font=("Arial", 12, "bold"), 
                bg="#f8f9fa", fg="#2c3e50").pack(side=tk.LEFT, padx=15, pady=10)
        
        # Kart içeriği
        dinner_body = tk.Frame(dinner_frame, bg="white")
        dinner_body.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        # Kalori seçimi
        dinner_calorie_frame = tk.Frame(dinner_body, bg="white")
        dinner_calorie_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(dinner_calorie_frame, text="Kalori Seçimi:", font=("Arial", 11), 
                bg="white", fg="#2c3e50").pack(side=tk.LEFT)
        self.aksam_kalori = ttk.Combobox(dinner_calorie_frame, values=[
            "1000 KCAL", "1200 KCAL", "1500 KCAL", "1800 KCAL", "2000 KCAL", "2200 KCAL", "2500 KCAL"
        ], state="readonly", width=15, font=("Arial", 11))
        self.aksam_kalori.current(2)  # Varsayılan 1500 KCAL
        self.aksam_kalori.pack(side=tk.LEFT, padx=(10, 0))
        
        # Program yazma alanı
        dinner_program_frame = tk.Frame(dinner_body, bg="white")
        dinner_program_frame.pack(fill=tk.BOTH, expand=True)
        
        tk.Label(dinner_program_frame, text="Akşam Yemeği Programı:", font=("Arial", 11), 
                bg="white", fg="#2c3e50").pack(anchor="w")
        self.aksam_text = tk.Text(dinner_program_frame, height=5, wrap=tk.WORD, font=("Arial", 11),
                                 relief=tk.SOLID, bd=1)
        self.aksam_text.pack(fill=tk.BOTH, expand=True, pady=(5, 0))
        
        # Ara Öğün kartı - 1. fotoğraftaki gibi modern tasarım
        snack_frame = tk.Frame(form_frame, bg="white", bd=1, relief=tk.SOLID, height=200)
        snack_frame.pack(fill=tk.X, pady=(0, 15))
        snack_frame.pack_propagate(False)
        
        # Kart başlığı
        snack_header = tk.Frame(snack_frame, bg="#f8f9fa", height=40)
        snack_header.pack(fill=tk.X)
        snack_header.pack_propagate(False)
        
        tk.Label(snack_header, text="Ara Öğün", font=("Arial", 12, "bold"), 
                bg="#f8f9fa", fg="#2c3e50").pack(side=tk.LEFT, padx=15, pady=10)
        
        # Kart içeriği - 1. fotoğraftaki gibi yan yana düzen
        snack_body = tk.Frame(snack_frame, bg="white")
        snack_body.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        # Sol taraf - Program yazma alanı
        snack_text_frame = tk.Frame(snack_body, bg="white")
        snack_text_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 15))
        
        self.ara_ogun_text = tk.Text(snack_text_frame, wrap=tk.WORD, font=("Arial", 11),
                                    relief=tk.SOLID, bd=1)
        self.ara_ogun_text.pack(fill=tk.BOTH, expand=True)
        self.ara_ogun_text.insert("1.0", "Ara Öğün Programını Yazınız...")
        
        # Sağ taraf - Kalori seçimi
        snack_calorie_frame = tk.Frame(snack_body, bg="white", width=200)
        snack_calorie_frame.pack(side=tk.RIGHT, fill=tk.Y)
        snack_calorie_frame.pack_propagate(False)
        
        tk.Label(snack_calorie_frame, text="Kalori Seçimi:", font=("Arial", 11), 
                bg="white", fg="#2c3e50").pack(pady=(0, 5))
        self.ara_ogun_kalori = ttk.Combobox(snack_calorie_frame, values=[
            "200 KCAL", "300 KCAL", "400 KCAL", "500 KCAL", "600 KCAL"
        ], state="readonly", width=15, font=("Arial", 11))
        self.ara_ogun_kalori.set("300 KCAL")
        self.ara_ogun_kalori.pack()
        # Kaydet butonu - 1. fotoğraftaki gibi modern tasarım
        button_frame = tk.Frame(form_frame, bg="white")
        button_frame.pack(fill=tk.X, pady=20)
        
        tk.Button(button_frame, text="Kaydet", bg="#27ae60", fg="white", 
                 relief=tk.FLAT, command=self.save_diet_program,
                 font=("Arial", 12, "bold"), padx=30, pady=12,
                 cursor="hand2").pack(side=tk.RIGHT)
        


    def render_recent_programs_sidebar(self, parent):
        """Sağ tarafta son oluşturulan mevcut diyet programlarını listeler."""
        try:
            container = tk.Frame(parent, bg="white", bd=1, relief=tk.SOLID)
            container.pack(fill=tk.BOTH, expand=True)
            
            header = tk.Frame(container, bg="#f0f2f5")
            header.pack(fill=tk.X)
            tk.Label(header, text="Mevcut Diyet Programları", font=("Arial", 11, "bold"),
                    bg="#f0f2f5", fg="#333").pack(side=tk.LEFT, padx=10, pady=6)
            
            body = tk.Frame(container, bg="white")
            body.pack(fill=tk.BOTH, expand=True, padx=10, pady=8)
            
            # Kayıtları çek
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT dp.id, d.ad, d.soyad, dp.program_tarihi, dp.kahvalti_kalori
                FROM diyet_programlari dp
                JOIN danisanlar d ON dp.danisan_id = d.id
                ORDER BY dp.olusturma_tarihi DESC
                LIMIT 10
            ''')
            programs = cursor.fetchall()
            
            if not programs:
                tk.Label(body, text="Henüz kayıt yok.", bg="white", fg="#666").pack(anchor="w")
                return
            
            for pid, ad, soyad, tarih, kcal in programs:
                row = tk.Frame(body, bg="white")
                row.pack(fill=tk.X, pady=2)
                tk.Label(row, text=f"#{pid} - {ad} {soyad}", bg="white", fg="#333").pack(side=tk.LEFT)
                tk.Label(row, text=f"{tarih} | {kcal} KCAL", bg="white", fg="#666").pack(side=tk.LEFT, padx=6)
                tk.Button(row, text="Detay", bg="#3498db", fg="white", relief=tk.FLAT, width=7,
                         command=lambda p_id=pid: self.show_diet_program_detail(p_id)).pack(side=tk.RIGHT)
        except Exception as e:
            messagebox.showerror("Hata", f"Mevcut programlar paneli hatası: {e}")
    
    def show_diet_program_detail(self, program_id):
        """Diyet programı detaylarını gösterir"""
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT dp.*, d.ad, d.soyad
                FROM diyet_programlari dp
                JOIN danisanlar d ON dp.danisan_id = d.id
                WHERE dp.id = ?
            ''', (program_id,))
            program = cursor.fetchone()
            
            if not program:
                messagebox.showerror("Hata", "Program bulunamadı!")
                return
            
            # Detay penceresi
            detail_window = tk.Toplevel(self.root)
            detail_window.title(f"Diyet Programı - {program[9]} {program[10]}")
            detail_window.geometry("800x600")
            detail_window.configure(bg="#f0f2f5")
            
            # Başlık
            title_frame = tk.Frame(detail_window, bg="#3498db", height=40)
            title_frame.pack(fill=tk.X)
            tk.Label(title_frame, text=f"Diyet Programı - {program[9]} {program[10]}", 
                    font=("Arial", 14, "bold"), bg="#3498db", fg="white").pack(pady=10)
            
            # Ana scrollable container
            main_container = tk.Frame(detail_window, bg="#f0f2f5")
            main_container.pack(fill=tk.BOTH, expand=True)
            
            # Canvas ve scrollbar
            canvas = tk.Canvas(main_container, bg="#f0f2f5")
            scrollbar = ttk.Scrollbar(main_container, orient="vertical", command=canvas.yview)
            scrollable_frame = tk.Frame(canvas, bg="#f0f2f5")
            
            scrollable_frame.bind(
                "<Configure>",
                lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
            )
            
            canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
            canvas.configure(yscrollcommand=scrollbar.set)
            
            canvas.pack(side="left", fill="both", expand=True)
            scrollbar.pack(side="right", fill="y")
            
            # Fare tekerleği ile kaydırma
            def _on_mousewheel(event):
                try:
                    canvas.yview_scroll(int(-1*(event.delta/120)), "units")
                except tk.TclError:
                    # Canvas destroyed, ignore
                    pass
            
            def bind_mousewheel(event):
                canvas.bind_all("<MouseWheel>", _on_mousewheel)
            
            def unbind_mousewheel(event):
                canvas.unbind_all("<MouseWheel>")
            
            canvas.bind("<Enter>", bind_mousewheel)
            canvas.bind("<Leave>", unbind_mousewheel)
            
            # İçerik
            content_frame = tk.Frame(scrollable_frame, bg="#f0f2f5")
            content_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
            
            # Program bilgileri
            info_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
            info_frame.pack(fill=tk.X, pady=5)
            
            tk.Label(info_frame, text="Program Bilgileri", font=("Arial", 12, "bold"), 
                    bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            info_body = tk.Frame(info_frame, bg="white")
            info_body.pack(fill=tk.X, padx=10, pady=10)
            
            program_info = [
                ("Hasta:", f"{program[9]} {program[10]}"),
                ("Program Tarihi:", program[2]),
                ("Genel Not:", program[3] if program[3] else "-")
            ]
            
            for i, (label, value) in enumerate(program_info):
                row_frame = tk.Frame(info_body, bg="white")
                row_frame.pack(fill=tk.X, pady=2)
                tk.Label(row_frame, text=label, font=("Arial", 10, "bold"), 
                        bg="white", fg="#333", width=15, anchor="w").pack(side=tk.LEFT)
                tk.Label(row_frame, text=str(value), 
                        bg="white", fg="#333").pack(side=tk.LEFT, padx=10)
            
            # Kahvaltı programı
            if program[4]:  # kahvalti_programi
                breakfast_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
                breakfast_frame.pack(fill=tk.BOTH, expand=True, pady=5)
                
                tk.Label(breakfast_frame, text=f"Kahvaltı Programı ({program[5]} KCAL)", 
                        font=("Arial", 12, "bold"), bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
                
                breakfast_text = tk.Text(breakfast_frame, height=8, wrap=tk.WORD)
                breakfast_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
                breakfast_text.insert("1.0", program[4])
                breakfast_text.config(state=tk.DISABLED)
            
            # Ara öğün programı
            if program[6]:  # ara_ogun_programi
                snack_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
                snack_frame.pack(fill=tk.BOTH, expand=True, pady=5)
                
                tk.Label(snack_frame, text=f"Ara Öğün Programı ({program[7]} KCAL)", 
                        font=("Arial", 12, "bold"), bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
                
                snack_text = tk.Text(snack_frame, height=8, wrap=tk.WORD)
                snack_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
                snack_text.insert("1.0", program[6])
                snack_text.config(state=tk.DISABLED)
            
            # Öğle yemeği programı
            if program[8]:  # ogle_programi
                lunch_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
                lunch_frame.pack(fill=tk.BOTH, expand=True, pady=5)
                
                tk.Label(lunch_frame, text=f"Öğle Yemeği Programı ({program[9]} KCAL)", 
                        font=("Arial", 12, "bold"), bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
                
                lunch_text = tk.Text(lunch_frame, height=8, wrap=tk.WORD)
                lunch_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
                lunch_text.insert("1.0", program[8])
                lunch_text.config(state=tk.DISABLED)
            
            # Akşam yemeği programı
            if program[10]:  # aksam_programi
                dinner_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
                dinner_frame.pack(fill=tk.BOTH, expand=True, pady=5)
                
                tk.Label(dinner_frame, text=f"Akşam Yemeği Programı ({program[11]} KCAL)", 
                        font=("Arial", 12, "bold"), bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
                
                dinner_text = tk.Text(dinner_frame, height=8, wrap=tk.WORD)
                dinner_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
                dinner_text.insert("1.0", program[10])
                dinner_text.config(state=tk.DISABLED)
            
            # Alt butonlar
            button_frame = tk.Frame(detail_window, bg="#f0f2f5")
            button_frame.pack(fill=tk.X, padx=20, pady=10)
            
            tk.Button(button_frame, text="Düzenle", bg="#3498db", fg="white", 
                     relief=tk.FLAT, command=lambda: self.edit_diet_program(program_id, detail_window)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="Yazdır", bg="#f39c12", fg="white", 
                     relief=tk.FLAT, command=lambda: self.print_diet_program(program)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="Kapat", bg="#95a5a6", fg="white", 
                     relief=tk.FLAT, command=detail_window.destroy).pack(side=tk.RIGHT, padx=5)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Program detay yükleme hatası: {e}")
    
    def edit_diet_program(self, program_id, parent_window):
        """Diyet programını düzenler"""
        try:
            # Program bilgilerini al
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT dp.*, d.ad, d.soyad
                FROM diyet_programlari dp
                JOIN danisanlar d ON dp.danisan_id = d.id
                WHERE dp.id = ?
            ''', (program_id,))
            program = cursor.fetchone()
            
            if not program:
                messagebox.showerror("Hata", "Program bulunamadı!")
                return
            
            # Düzenleme penceresi
            edit_window = tk.Toplevel(self.root)
            edit_window.title(f"Diyet Programı Düzenle - {program[9]} {program[10]}")
            edit_window.geometry("900x700")
            edit_window.configure(bg="#f0f2f5")
            
            # Başlık
            title_frame = tk.Frame(edit_window, bg="#3498db", height=40)
            title_frame.pack(fill=tk.X)
            tk.Label(title_frame, text=f"Diyet Programı Düzenle - {program[9]} {program[10]}", 
                    font=("Arial", 14, "bold"), bg="#3498db", fg="white").pack(pady=10)
            
            # Ana scrollable container
            main_container = tk.Frame(edit_window, bg="#f0f2f5")
            main_container.pack(fill=tk.BOTH, expand=True)
            
            # Canvas ve scrollbar
            canvas = tk.Canvas(main_container, bg="#f0f2f5")
            scrollbar = ttk.Scrollbar(main_container, orient="vertical", command=canvas.yview)
            scrollable_frame = tk.Frame(canvas, bg="#f0f2f5")
            
            scrollable_frame.bind(
                "<Configure>",
                lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
            )
            
            canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
            canvas.configure(yscrollcommand=scrollbar.set)
            
            canvas.pack(side="left", fill="both", expand=True)
            scrollbar.pack(side="right", fill="y")
            
            # Fare tekerleği ile kaydırma
            def _on_mousewheel(event):
                try:
                    canvas.yview_scroll(int(-1*(event.delta/120)), "units")
                except tk.TclError:
                    pass
            
            def bind_mousewheel(event):
                canvas.bind_all("<MouseWheel>", _on_mousewheel)
            
            def unbind_mousewheel(event):
                canvas.unbind_all("<MouseWheel>")
            
            canvas.bind("<Enter>", bind_mousewheel)
            canvas.bind("<Leave>", unbind_mousewheel)
            
            # İçerik
            content_frame = tk.Frame(scrollable_frame, bg="#f0f2f5")
            content_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
            
            # Program bilgileri
            info_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
            info_frame.pack(fill=tk.X, pady=5)
            
            tk.Label(info_frame, text="Program Bilgileri", font=("Arial", 12, "bold"), 
                    bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            info_body = tk.Frame(info_frame, bg="white")
            info_body.pack(fill=tk.X, padx=10, pady=10)
            
            # Tarih düzenleme
            date_row = tk.Frame(info_body, bg="white")
            date_row.pack(fill=tk.X, pady=2)
            tk.Label(date_row, text="Program Tarihi:", font=("Arial", 10, "bold"), 
                    bg="white", fg="#333", width=15, anchor="w").pack(side=tk.LEFT)
            self.edit_program_tarihi = tk.Entry(date_row, width=20)
            self.edit_program_tarihi.insert(0, program[2])
            self.edit_program_tarihi.pack(side=tk.LEFT, padx=10)
            
            # Genel not düzenleme
            note_row = tk.Frame(info_body, bg="white")
            note_row.pack(fill=tk.X, pady=2)
            tk.Label(note_row, text="Genel Not:", font=("Arial", 10, "bold"), 
                    bg="white", fg="#333", width=15, anchor="w").pack(side=tk.LEFT)
            self.edit_genel_not = tk.Text(note_row, height=3, width=50)
            self.edit_genel_not.insert("1.0", program[3] if program[3] else "")
            self.edit_genel_not.pack(side=tk.LEFT, padx=10)
            
            # Kahvaltı programı
            breakfast_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
            breakfast_frame.pack(fill=tk.BOTH, expand=True, pady=5)
            
            tk.Label(breakfast_frame, text=f"Kahvaltı Programı ({program[5]} KCAL)", 
                    font=("Arial", 12, "bold"), bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            self.edit_kahvalti_programi = tk.Text(breakfast_frame, height=8, wrap=tk.WORD)
            self.edit_kahvalti_programi.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
            self.edit_kahvalti_programi.insert("1.0", program[4] if program[4] else "")
            
            # Ara öğün programı
            snack_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
            snack_frame.pack(fill=tk.BOTH, expand=True, pady=5)
            
            tk.Label(snack_frame, text=f"Ara Öğün Programı ({program[7]} KCAL)", 
                    font=("Arial", 12, "bold"), bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            self.edit_ara_ogun_programi = tk.Text(snack_frame, height=8, wrap=tk.WORD)
            self.edit_ara_ogun_programi.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
            self.edit_ara_ogun_programi.insert("1.0", program[6] if program[6] else "")
            
            # Öğle yemeği programı
            lunch_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
            lunch_frame.pack(fill=tk.BOTH, expand=True, pady=5)
            
            tk.Label(lunch_frame, text=f"Öğle Yemeği Programı ({program[8]} KCAL)", 
                    font=("Arial", 12, "bold"), bg="#f0f2f5", fg="#333").pack(fill=tk.X, padx=10, pady=5)
            
            self.edit_ogle_programi = tk.Text(lunch_frame, height=8, wrap=tk.WORD)
            self.edit_ogle_programi.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
            self.edit_ogle_programi.insert("1.0", program[8] if program[8] else "")
            
            # Alt butonlar
            button_frame = tk.Frame(edit_window, bg="#f0f2f5")
            button_frame.pack(fill=tk.X, padx=20, pady=10)
            
            tk.Button(button_frame, text="Kaydet", bg="#27ae60", fg="white", 
                     relief=tk.FLAT, command=lambda: self.save_diet_program_edit(program_id, edit_window, parent_window)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="İptal", bg="#e74c3c", fg="white", 
                     relief=tk.FLAT, command=edit_window.destroy).pack(side=tk.RIGHT, padx=5)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Program düzenleme hatası: {e}")
    
    def save_diet_program_edit(self, program_id, edit_window, parent_window):
        """Diyet programı düzenleme bilgilerini kaydeder"""
        try:
            # Form verilerini al
            program_tarihi = self.edit_program_tarihi.get().strip()
            genel_not = self.edit_genel_not.get("1.0", tk.END).strip()
            kahvalti_programi = self.edit_kahvalti_programi.get("1.0", tk.END).strip()
            ara_ogun_programi = self.edit_ara_ogun_programi.get("1.0", tk.END).strip()
            ogle_programi = self.edit_ogle_programi.get("1.0", tk.END).strip()
            
            # Veritabanını güncelle
            cursor = self.conn.cursor()
            cursor.execute('''
                UPDATE diyet_programlari 
                SET program_tarihi = ?, genel_not = ?, kahvalti_programi = ?, 
                    ara_ogun_programi = ?, ogle_programi = ?
                WHERE id = ?
            ''', (program_tarihi, genel_not, kahvalti_programi, ara_ogun_programi, ogle_programi, program_id))
            
            self.conn.commit()
            
            messagebox.showinfo("Başarılı", "Diyet programı başarıyla güncellendi!")
            edit_window.destroy()
            parent_window.destroy()  # Ana detay penceresini de kapat
            
        except Exception as e:
            messagebox.showerror("Hata", f"Program kaydetme hatası: {e}")
    
    def print_diet_program(self, program):
        """Diyet programını yazdırır veya PDF olarak kaydeder"""
        try:
            from tkinter import filedialog
            import os
            
            # Yazdırma seçenekleri dialogu
            choice = messagebox.askyesnocancel(
                "Yazdırma Seçeneği",
                "Nasıl yazdırmak istiyorsunuz?\n\nEvet: Yazıcıdan kağıt olarak\nHayır: Dosya olarak kaydet\nİptal: Çık"
            )
            
            if choice is None:  # İptal
                return
            elif choice:  # Evet - Yazıcıya gönder
                self.print_to_printer(program)
            else:  # Hayır - Dosyaya kaydet
                self.save_to_file(program)
                
        except Exception as e:
            messagebox.showerror("Hata", f"Yazdırma hatası: {e}")
    
    def print_to_printer(self, program):
        """Diyet programını yazıcıya gönderir"""
        try:
            import tempfile
            import subprocess
            import platform
            
            # Yazıcı kontrolü
            if not self.check_printer_available():
                messagebox.showerror("Yazıcı Hatası", "Yazıcı bilgisayara bağlı değil!\n\nLütfen yazıcınızı kontrol edin:\n- Yazıcının açık olduğundan emin olun\n- USB kablosunun bağlı olduğunu kontrol edin\n- Yazıcı sürücülerinin yüklü olduğunu kontrol edin")
                return
            
            # Geçici dosya oluştur
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False, encoding='utf-8') as temp_file:
                content = self.format_diet_program_for_print(program)
                temp_file.write(content)
                temp_file_path = temp_file.name
            
            # İşletim sistemine göre yazıcıya gönder
            system = platform.system()
            
            if system == "Windows":
                # Windows'ta notepad ile yazdır
                subprocess.run(['notepad', '/p', temp_file_path], check=True)
            elif system == "Darwin":  # macOS
                subprocess.run(['lpr', temp_file_path], check=True)
            else:  # Linux
                subprocess.run(['lp', temp_file_path], check=True)
            
            messagebox.showinfo("Başarılı", "Yazdırma işlemi başlatıldı!")
            
            # Geçici dosyayı sil
            try:
                os.unlink(temp_file_path)
            except:
                pass
                
        except subprocess.CalledProcessError:
            messagebox.showerror("Yazıcı Hatası", "Yazıcıya gönderilemedi!\n\nOlası nedenler:\n- Yazıcı kapalı veya bağlı değil\n- Yazıcı sürücüleri eksik\n- Yazıcı kağıt bitti\n- Yazıcı kilitli")
        except Exception as e:
            messagebox.showerror("Hata", f"Yazıcıya gönderme hatası: {e}")
    
    def check_printer_available(self):
        """Yazıcının mevcut olup olmadığını kontrol eder"""
        try:
            import subprocess
            import platform
            
            system = platform.system()
            
            if system == "Windows":
                # Windows'ta yazıcı listesini kontrol et
                result = subprocess.run(['wmic', 'printer', 'get', 'name'], 
                                      capture_output=True, text=True, timeout=10)
                if result.returncode == 0 and result.stdout.strip():
                    # En az bir yazıcı varsa True döndür
                    lines = [line.strip() for line in result.stdout.split('\n') if line.strip()]
                    return len(lines) > 1  # Header + en az bir yazıcı
                return False
                
            elif system == "Darwin":  # macOS
                result = subprocess.run(['lpstat', '-p'], 
                                      capture_output=True, text=True, timeout=10)
                return result.returncode == 0 and bool(result.stdout.strip())
                
            else:  # Linux
                result = subprocess.run(['lpstat', '-p'], 
                                      capture_output=True, text=True, timeout=10)
                return result.returncode == 0 and bool(result.stdout.strip())
                
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, FileNotFoundError):
            # Komut çalıştırılamazsa veya timeout olursa False döndür
            return False
        except Exception:
            return False
    
    def save_to_file(self, program):
        """Diyet programını dosya olarak kaydeder"""
        try:
            from tkinter import filedialog
            import os
            
            # Dosya kaydetme dialogu
            filename = filedialog.asksaveasfilename(
                defaultextension=".txt",
                filetypes=[("Metin Dosyası", "*.txt"), ("Tüm Dosyalar", "*.*")],
                title="Diyet Programını Kaydet",
                initialfile=f"Diyet_Programi_{str(program[9])}_{str(program[10])}_{str(program[2]).replace('/', '_')}.txt"
            )
            
            if not filename:
                return
            
            # Yazdırılacak içeriği hazırla
            content = self.format_diet_program_for_print(program)
            
            # Dosyaya yaz
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(content)
            
            messagebox.showinfo("Başarılı", f"Diyet programı başarıyla kaydedildi:\n{filename}")
            
            # Dosyayı varsayılan programla aç
            try:
                os.startfile(filename)
            except:
                pass
                
        except Exception as e:
            messagebox.showerror("Hata", f"Dosya kaydetme hatası: {e}")
    
    def format_date_input(self, event):
        """Tarih girişini otomatik formatlar (DD/MM/YYYY)"""
        try:
            widget = event.widget
            current_text = widget.get()
            
            # Sadece rakamları al
            numbers_only = ''.join(filter(str.isdigit, current_text))
            
            # Maksimum 8 rakam (DDMMYYYY)
            if len(numbers_only) > 8:
                numbers_only = numbers_only[:8]
            
            # Formatla
            formatted = ""
            if len(numbers_only) >= 1:
                formatted += numbers_only[:2]  # Gün
            if len(numbers_only) >= 3:
                formatted += "/" + numbers_only[2:4]  # Ay
            if len(numbers_only) >= 5:
                formatted += "/" + numbers_only[4:8]  # Yıl
            
            # Cursor pozisyonunu kaydet
            cursor_pos = widget.index(tk.INSERT)
            
            # Metni güncelle
            widget.delete(0, tk.END)
            widget.insert(0, formatted)
            
            # Cursor pozisyonunu geri yükle (mümkünse)
            try:
                if cursor_pos <= len(formatted):
                    widget.icursor(cursor_pos)
                else:
                    widget.icursor(len(formatted))
            except:
                widget.icursor(len(formatted))
                
        except Exception:
            pass  # Hata durumunda sessizce devam et
    
    def format_diet_program_for_print(self, program):
        """Diyet programını yazdırma için formatlar"""
        content = []
        content.append("=" * 60)
        content.append("DİYET PROGRAMI")
        content.append("=" * 60)
        content.append("")
        
        # Hasta bilgileri
        content.append("HASTA BİLGİLERİ:")
        content.append("-" * 30)
        content.append(f"Hasta: {str(program[9])} {str(program[10])}")
        content.append(f"Program Tarihi: {str(program[2])}")
        content.append(f"Genel Not: {str(program[3]) if program[3] else '-'}")
        content.append("")
        
        # Kahvaltı programı
        if program[4]:
            content.append("KAHVALTI PROGRAMI:")
            content.append("-" * 30)
            content.append(f"Kalori: {str(program[5])} KCAL")
            content.append("")
            content.append(str(program[4]))
            content.append("")
            content.append("")
        
        # Ara öğün programı
        if program[6]:
            content.append("ARA ÖĞÜN PROGRAMI:")
            content.append("-" * 30)
            content.append(f"Kalori: {str(program[7])} KCAL")
            content.append("")
            content.append(str(program[6]))
            content.append("")
            content.append("")
        
        # Öğle yemeği programı
        if program[8]:
            content.append("ÖĞLE YEMEĞİ PROGRAMI:")
            content.append("-" * 30)
            content.append(f"Kalori: {str(program[8])} KCAL")
            content.append("")
            content.append(str(program[8]))
            content.append("")
            content.append("")
        
        # Akşam yemeği programı
        if program[10]:
            content.append("AKŞAM YEMEĞİ PROGRAMI:")
            content.append("-" * 30)
            content.append(f"Kalori: {str(program[11])} KCAL")
            content.append("")
            content.append(str(program[10]))
            content.append("")
            content.append("")
        
        content.append("=" * 60)
        content.append(f"Yazdırma Tarihi: {datetime.now().strftime('%d/%m/%Y %H:%M')}")
        content.append("=" * 60)
        
        return "\n".join(content)
    
    
    def show_patient_diet_programs(self, patient_id):
        """Hastanın diyet programlarını gösterir"""
        try:
            # Hasta bilgilerini al
            cursor = self.conn.cursor()
            cursor.execute('SELECT ad, soyad FROM danisanlar WHERE id = ?', (patient_id,))
            patient = cursor.fetchone()
            
            if not patient:
                messagebox.showerror("Hata", "Hasta bulunamadı!")
                return
            
            # Program listesi penceresi
            programs_window = tk.Toplevel(self.root)
            programs_window.title(f"Diyet Programları - {patient[0]} {patient[1]}")
            programs_window.geometry("800x600")
            programs_window.configure(bg="#f0f2f5")
            
            # Başlık
            title_frame = tk.Frame(programs_window, bg="#3498db", height=40)
            title_frame.pack(fill=tk.X)
            tk.Label(title_frame, text=f"Diyet Programları - {patient[0]} {patient[1]}", 
                    font=("Arial", 14, "bold"), bg="#3498db", fg="white").pack(pady=10)
            
            # İçerik
            content_frame = tk.Frame(programs_window, bg="#f0f2f5")
            content_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
            
            # Program listesi
            list_frame = tk.Frame(content_frame, bg="white", bd=1, relief=tk.SOLID)
            list_frame.pack(fill=tk.BOTH, expand=True)
            
            # Başlık satırı
            header_frame = tk.Frame(list_frame, bg="#f0f2f5")
            header_frame.pack(fill=tk.X)
            header_frame.grid_columnconfigure(0, weight=1)
            header_frame.grid_columnconfigure(1, weight=2)
            header_frame.grid_columnconfigure(2, weight=1)
            header_frame.grid_columnconfigure(3, weight=1)
            
            headers = ["ID", "Program Tarihi", "Kahvaltı Kalori", "İşlemler"]
            for i, header in enumerate(headers):
                tk.Label(header_frame, text=header, font=("Arial", 10, "bold"), 
                        bg="#f0f2f5", fg="#333").grid(row=0, column=i, padx=5, pady=5, sticky="w")
            
            # Hastanın programlarını çek
            cursor.execute('''
                SELECT id, program_tarihi, kahvalti_kalori, olusturma_tarihi
                FROM diyet_programlari 
                WHERE danisan_id = ? 
                ORDER BY olusturma_tarihi DESC
            ''', (patient_id,))
            programs = cursor.fetchall()
            
            if not programs:
                no_programs_frame = tk.Frame(list_frame, bg="white")
                no_programs_frame.pack(fill=tk.BOTH, expand=True)
                tk.Label(no_programs_frame, text="Bu hasta için henüz diyet programı oluşturulmamış.", 
                        font=("Arial", 12), bg="white", fg="#666").pack(expand=True)
            else:
                # Program satırları
                for row_idx, program in enumerate(programs):
                    row_frame = tk.Frame(list_frame, bg="white")
                    row_frame.pack(fill=tk.X)
                    row_frame.grid_columnconfigure(0, weight=1)
                    row_frame.grid_columnconfigure(1, weight=2)
                    row_frame.grid_columnconfigure(2, weight=1)
                    row_frame.grid_columnconfigure(3, weight=1)
                    
                    # Program bilgilerini göster
                    tk.Label(row_frame, text=str(program[0]), bg="white", fg="#333", 
                            anchor="w").grid(row=row_idx, column=0, padx=5, pady=3, sticky="ew")
                    
                    tk.Label(row_frame, text=program[1], bg="white", fg="#333", 
                            anchor="w").grid(row=row_idx, column=1, padx=5, pady=3, sticky="ew")
                    
                    tk.Label(row_frame, text=f"{program[2]} KCAL", bg="white", fg="#333", 
                            anchor="w").grid(row=row_idx, column=2, padx=5, pady=3, sticky="ew")
                    
                    # İşlemler butonu
                    action_button = tk.Button(row_frame, text="Detay", bg="#3498db", fg="white", 
                                            relief=tk.FLAT, width=8,
                                            command=lambda p_id=program[0]: self.show_diet_program_detail(p_id))
                    action_button.grid(row=row_idx, column=3, padx=5, pady=3)
            
            # Alt butonlar
            button_frame = tk.Frame(programs_window, bg="#f0f2f5")
            button_frame.pack(fill=tk.X, padx=20, pady=10)
            
            tk.Button(button_frame, text="Yeni Program Oluştur", bg="#27ae60", fg="white", 
                     relief=tk.FLAT, command=lambda: self.create_program_for_patient(patient_id, programs_window)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="Kapat", bg="#95a5a6", fg="white", 
                     relief=tk.FLAT, command=programs_window.destroy).pack(side=tk.RIGHT, padx=5)
            
        except Exception as e:
            messagebox.showerror("Hata", f"Programları yükleme hatası: {e}")
    
    def create_program_for_patient(self, patient_id, parent_window):
        """Belirli bir hasta için yeni program oluşturur"""
        parent_window.destroy()
        
        # Hasta bilgilerini al
        cursor = self.conn.cursor()
        cursor.execute('SELECT ad, soyad FROM danisanlar WHERE id = ?', (patient_id,))
        patient = cursor.fetchone()
        
        if not patient:
            messagebox.showerror("Hata", "Hasta bulunamadı!")
            return
        
        # Diyet programı formunu aç
        self.show_diet_program_form()
        
        # Hasta seçimini otomatik yap
        self.selected_patient_id = patient_id
        messagebox.showinfo("Bilgi", f"{patient[0]} {patient[1]} için program oluşturuluyor...")

    def show_waiting_clients(self):
        """Beklenen Danışanlar sayfasını göster"""
        self.clear_page()
        
        # Başlık
        title_frame = tk.Frame(self.page_frame, bg="#ecf0f1")
        title_frame.pack(fill=tk.X, pady=(0, 20))
        
        title_label = tk.Label(title_frame, text="Beklenen Danışanlar", 
                              font=("Arial", 24, "bold"), 
                              bg="#ecf0f1", fg="#2c3e50")
        title_label.pack(pady=20)
        
        # Ana içerik alanı
        main_frame = tk.Frame(self.page_frame, bg="#ecf0f1")
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20)
        
        # Sol panel - Danışan listesi
        left_panel = tk.Frame(main_frame, bg="white", width=400)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        left_panel.pack_propagate(False)
        
        # Arama çubuğu
        search_frame = tk.Frame(left_panel, bg="white")
        search_frame.pack(fill=tk.X, padx=20, pady=20)
        
        search_label = tk.Label(search_frame, text="Danışan Ara:", 
                               font=("Arial", 12, "bold"), 
                               bg="white", fg="#2c3e50")
        search_label.pack(anchor=tk.W)
        
        self.search_var = tk.StringVar()
        self.search_var.trace("w", self.filter_clients)
        search_entry = tk.Entry(search_frame, textvariable=self.search_var, 
                               font=("Arial", 12), width=30)
        search_entry.pack(fill=tk.X, pady=(5, 0))
        
        # Danışan listesi
        list_frame = tk.Frame(left_panel, bg="white")
        list_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))
        
        # Liste başlığı
        list_title = tk.Label(list_frame, text="Devam Eden Danışanlar", 
                             font=("Arial", 14, "bold"), 
                             bg="white", fg="#2c3e50")
        list_title.pack(anchor=tk.W, pady=(0, 5))
        
        # Mavi çizgi
        blue_line = tk.Frame(list_frame, bg="#3498db", height=2)
        blue_line.pack(fill=tk.X, pady=(0, 10))
        
        # Liste kutusu
        listbox_frame = tk.Frame(list_frame, bg="white")
        listbox_frame.pack(fill=tk.BOTH, expand=True)
        
        scrollbar = tk.Scrollbar(listbox_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.clients_listbox = tk.Listbox(listbox_frame, 
                                         font=("Arial", 11), 
                                         yscrollcommand=scrollbar.set,
                                         selectmode=tk.SINGLE)
        self.clients_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=self.clients_listbox.yview)
        
        # Sağ panel - Randevu bilgileri
        right_panel = tk.Frame(main_frame, bg="white", width=300)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(10, 0))
        right_panel.pack_propagate(False)
        
        # Randevu bilgileri başlığı
        appointment_title = tk.Label(right_panel, text="Randevu Bilgileri", 
                                    font=("Arial", 14, "bold"), 
                                    bg="white", fg="#2c3e50")
        appointment_title.pack(pady=20)
        
        # Tarih ve saat bilgileri
        info_frame = tk.Frame(right_panel, bg="white")
        info_frame.pack(fill=tk.X, padx=20)
        
        # Tarih
        date_label = tk.Label(info_frame, text="Tarih:", 
                             font=("Arial", 12, "bold"), 
                             bg="white", fg="#2c3e50")
        date_label.pack(anchor=tk.W, pady=(0, 5))
        
        self.date_var = tk.StringVar()
        self.date_var.set(self.get_current_date())
        date_entry = tk.Entry(info_frame, textvariable=self.date_var, 
                             font=("Arial", 12), state="readonly")
        date_entry.pack(fill=tk.X, pady=(0, 15))
        
        # Saat
        time_label = tk.Label(info_frame, text="Saat:", 
                             font=("Arial", 12, "bold"), 
                             bg="white", fg="#2c3e50")
        time_label.pack(anchor=tk.W, pady=(0, 5))
        
        # Randevu Saati - Combobox ile seçim
        time_slots = ["Seçiniz", "09:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00", "16:00", "17:00"]
        self.time_var = tk.StringVar()
        time_combobox = ttk.Combobox(info_frame, textvariable=self.time_var, 
                                     values=time_slots, state="readonly", 
                                     font=("Arial", 12), width=20)
        time_combobox.set("Seçiniz")
        time_combobox.pack(fill=tk.X, pady=(0, 15))
        
        # Diyetisyen
        dietitian_label = tk.Label(info_frame, text="Diyetisyen:", 
                                  font=("Arial", 12, "bold"), 
                                  bg="white", fg="#2c3e50")
        dietitian_label.pack(anchor=tk.W, pady=(0, 5))
        
        self.dietitian_var = tk.StringVar()
        self.dietitian_var.set(self.current_username)  # Kullanıcı adı
        dietitian_entry = tk.Entry(info_frame, textvariable=self.dietitian_var, 
                                  font=("Arial", 12), state="readonly")
        dietitian_entry.pack(fill=tk.X, pady=(0, 20))
        
        # Butonlar
        button_frame = tk.Frame(right_panel, bg="white")
        button_frame.pack(fill=tk.X, padx=20, pady=20)
        
        add_button = tk.Button(button_frame, text="Günlük Çizelgeye Ekle", 
                              font=("Arial", 12, "bold"), 
                              bg="#27ae60", fg="white", 
                              command=self.add_to_schedule)
        add_button.pack(fill=tk.X, pady=(0, 10))
        
        cancel_button = tk.Button(button_frame, text="İptal", 
                                 font=("Arial", 12), 
                                 bg="#95a5a6", fg="white", 
                                 command=self.show_home_page)
        cancel_button.pack(fill=tk.X)
        
        # Danışan listesini doldur
        self.populate_clients_list()
        
        # Liste seçim olayı
        self.clients_listbox.bind("<<ListboxSelect>>", self.on_client_select)

    def get_current_date(self):
        """Mevcut tarihi döndür"""
        from datetime import datetime
        return datetime.now().strftime("%d/%m/%Y")

    def get_current_time(self):
        """Mevcut saati döndür"""
        from datetime import datetime
        return datetime.now().strftime("%H:%M")

    def populate_clients_list(self):
        """Danışan listesini doldur"""
        try:
            # Veritabanından devam eden danışanları çek
            conn = self.conn
            cursor = conn.cursor()
            
            # Devam eden danışanları çek (aktif olanlar)
            cursor.execute("""
                SELECT ad, soyad, telefon 
                FROM danisanlar 
                WHERE durum = 'aktif' 
                ORDER BY ad, soyad
            """)
            
            clients = cursor.fetchall()
            
            print(f"Veritabanından {len(clients)} danışan bulundu")
            
            # Danışan verilerini formatla
            self.clients_data = []
            for client in clients:
                ad, soyad, telefon = client
                full_name = f"{ad} {soyad}".upper()
                self.clients_data.append({
                    "name": full_name,
                    "phone": telefon or "Telefon yok"
                })
            
            print(f"Formatlanmış {len(self.clients_data)} danışan")
            
        except Exception as e:
            print(f"Veritabanı hatası: {e}")
            # Hata durumunda test verileri ekle
            self.clients_data = [
                {"name": "KEVSER YILMAZ", "phone": "0532 123 45 67"},
                {"name": "AYŞE KAYA", "phone": "0533 234 56 78"},
                {"name": "FATMA ÖZ", "phone": "0534 345 67 89"},
            ]
        
        self.filtered_clients = self.clients_data.copy()
        self.update_clients_display()

    def filter_clients(self, *args):
        """Danışan listesini filtrele"""
        search_term = self.search_var.get().lower()
        if search_term:
            self.filtered_clients = [client for client in self.clients_data 
                                   if search_term in client["name"].lower()]
        else:
            self.filtered_clients = self.clients_data.copy()
        self.update_clients_display()

    def update_clients_display(self):
        """Danışan listesini güncelle"""
        self.clients_listbox.delete(0, tk.END)
        
        if not self.filtered_clients:
            # Liste boşsa "danışan bulunamıyor" mesajı göster
            self.clients_listbox.insert(tk.END, "Danışan bulunamıyor")
            # Mesajı seçilemez yap
            self.clients_listbox.configure(state="disabled")
        else:
            # Normal danışan listesi
            self.clients_listbox.configure(state="normal")
            for client in self.filtered_clients:
                self.clients_listbox.insert(tk.END, client["name"])

    def on_client_select(self, event):
        """Danışan seçildiğinde"""
        selection = self.clients_listbox.curselection()
        if selection and self.filtered_clients:
            index = selection[0]
            # "Danışan bulunamıyor" mesajı seçilmemeli
            if index < len(self.filtered_clients):
                selected_client = self.filtered_clients[index]
                # Seçilen danışan bilgisini sakla
                self.selected_client = selected_client

    def add_to_schedule(self):
        """Seçilen danışanı günlük çizelgeye ekle"""
        if not hasattr(self, 'selected_client') or not self.selected_client:
            tk.messagebox.showwarning("Uyarı", "Lütfen bir danışan seçin!")
            return
        
        # Saat kontrolü
        selected_time = self.time_var.get().strip()
        if not selected_time or selected_time == "Seçiniz":
            tk.messagebox.showwarning("Uyarı", "Lütfen bir saat seçin!")
            return
        
        # Ana sayfadaki günlük çizelgeye ekle
        self.add_client_to_daily_schedule(
            self.selected_client["name"],
            self.dietitian_var.get(),
            self.date_var.get(),
            selected_time
        )
        
        # Başarı mesajı
        tk.messagebox.showinfo("Başarılı", 
                              f"{self.selected_client['name']} günlük çizelgeye eklendi!")
        
        # Ana sayfaya dön ve çizelgeyi güncelle
        self.show_home_page()
        # Ana sayfa yüklendikten sonra çizelgeyi güncelle
        self.root.after(100, self.update_daily_schedule_display)

    def add_client_to_daily_schedule(self, client_name, dietitian, date, time):
        """Danışanı ana sayfadaki günlük çizelgeye ekle"""
        try:
            # Tarihi ISO'ya çevirerek veritabanında sıralanabilir/karşılaştırılabilir formatta tut
            def _to_iso(dstr: str) -> str:
                # Beklenen giriş: dd/mm/yyyy veya yyyy-mm-dd
                try:
                    if '/' in dstr:
                        day, month, year = dstr.split('/')
                        return f"{year}-{month.zfill(2)}-{day.zfill(2)}"
                    elif '-' in dstr:
                        # Zaten ISO formatında
                        return dstr
                    return dstr
                except Exception:
                    return dstr  # Beklenmedik formatta ise olduğu gibi kaydet
            
            iso_date = _to_iso(date)
            tarih_saat_str = f"{iso_date} {time}"
            
            cursor = self.conn.cursor()
            
            # Kontrol 1: Aynı danışan aynı gün içinde 1'den fazla randevu alamaz
            # Tarih karşılaştırması için sadece tarih kısmını kullan
            cursor.execute('''
                SELECT COUNT(*) FROM gunluk_cizelge 
                WHERE danisan_adi = ? AND date(tarih_saat) = date(?)
            ''', (client_name, iso_date))
            
            same_day_count = cursor.fetchone()[0]
            if same_day_count > 0:
                messagebox.showwarning("Uyarı", 
                    f"{client_name} için {date} tarihinde zaten bir randevu bulunmaktadır!\n\nAynı kişi 1 gün içerisinde 1'den fazla randevu alamaz.")
                return False
            
            # Kontrol 2: Herhangi bir saatte randevu varsa o saate başka randevu verilemez
            cursor.execute('''
                SELECT COUNT(*) FROM gunluk_cizelge 
                WHERE tarih_saat = ?
            ''', (tarih_saat_str,))
            
            same_time_count = cursor.fetchone()[0]
            if same_time_count > 0:
                messagebox.showwarning("Uyarı", 
                    f"{date} {time} saatinde zaten bir randevu bulunmaktadır!\n\nAynı saatte birden fazla randevu verilemez.")
                return False
            
            # Veritabanına kaydet
            cursor.execute('''
                INSERT INTO gunluk_cizelge (danisan_adi, diyetisyen, tarih_saat, durum)
                VALUES (?, ?, ?, ?)
            ''', (client_name, dietitian, tarih_saat_str, "Bekleniyor"))
            self.conn.commit()
            
            # Yeni randevu eklendikten sonra, aynı danışanın önceki "Bekleniyor" randevularını
            # veritabanından SİLME; sadece durumunu 'İptal' olarak güncelle (kayıt kalsın)
            try:
                cursor.execute('''
                    UPDATE gunluk_cizelge
                    SET durum = 'İptal'
                    WHERE danisan_adi = ? AND durum = 'Bekleniyor' AND tarih_saat <> ?
                ''', (client_name, tarih_saat_str))
                self.conn.commit()
                # Günlüğe yaz
                try:
                    self.log_event("appointment_add", f"{client_name} - {dietitian} - {date} {time}")
                except Exception:
                    pass
            except Exception as cleanup_err:
                print(f"Eski bekleyen randevular güncellenirken hata: {cleanup_err}")

            # Mevcut listedeki eski bekleyen kayıtları da temizle (yeni eklenen hariç)
            try:
                iso_dt = f"{iso_date} {time}"
                # Ekranda dd/mm/yyyy biçiminde tutulmuş olma olasılığına karşı ikinci temsil
                ddmm_dt = iso_dt
                try:
                    y, m, d = iso_date.split('-')
                    ddmm_dt = f"{d}/{m}/{y} {time}"
                except Exception:
                    pass
                
                # Yalnızca aynı tarih-saatteki mükerrer kaydı temizle.
                # Farklı günlerdeki önceki randevular silinmez; böylece
                # danışan yeni seçilen tarihte tekrar listede görünür.
                self.daily_schedule_data = [
                    apt for apt in self.daily_schedule_data
                    if not (
                        apt.get("client_name") == client_name and
                        apt.get("status") == "Bekleniyor" and
                        apt.get("date_time") in (iso_dt, ddmm_dt)
                    )
                ]
            except Exception as list_cleanup_err:
                print(f"Liste temizleme hatası: {list_cleanup_err}")
            
            # Yeni randevu verisi oluştur ve çizelge verilerine ekle
            new_appointment = {
                "date_time": f"{date} {time}",
                "client_name": client_name,
                "dietitian": dietitian,
                "status": "Bekleniyor"
            }
            self.daily_schedule_data.append(new_appointment)
            
            print(f"Danışan eklendi: {client_name} - {dietitian} - {date} - {time}")
            print(f"Toplam randevu sayısı: {len(self.daily_schedule_data)}")
            return True
            
        except Exception as e:
            print(f"Randevu kaydetme hatası: {e}")
            messagebox.showerror("Hata", f"Randevu kaydedilemedi: {e}")
            return False

    def update_daily_schedule_display(self):
        """Günlük çizelge görünümünü güncelle - Seçilen tarihe göre filtreler"""
        # schedule_content_frame henüz oluşturulmamışsa çık
        if not hasattr(self, 'schedule_content_frame'):
            return
        
        # Seçilen tarih (eğer yoksa bugün)
        selected_date = getattr(self, 'selected_schedule_date', date.today())
        selected_date_str = selected_date.strftime("%d/%m/%Y")
            
        try:
            # Seçili randevuyu temizle ve butonu disabled yap
            self.selected_appointment = None
            if hasattr(self, 'delete_appointment_button'):
                self.delete_appointment_button.config(state=tk.DISABLED)
            
            # Mevcut içeriği temizle
            for widget in self.schedule_content_frame.winfo_children():
                widget.destroy()
            
            # Seçilen tarihe göre randevuları filtrele
            filtered_appointments = []
            for appointment in self.daily_schedule_data:
                # appointment["date_time"] formatı: "dd/mm/yyyy HH:MM" veya "yyyy-mm-dd HH:MM"
                date_time_str = appointment["date_time"]
                try:
                    # Tarih kısmını çıkar
                    if ' ' in date_time_str:
                        date_part = date_time_str.split(' ')[0]
                    else:
                        date_part = date_time_str
                    
                    # Tarih formatını normalize et (dd/mm/yyyy veya yyyy-mm-dd)
                    if '/' in date_part:
                        # dd/mm/yyyy formatı
                        day, month, year = date_part.split('/')
                        appt_date_str = f"{day.zfill(2)}/{month.zfill(2)}/{year}"
                    elif '-' in date_part:
                        # yyyy-mm-dd formatı
                        year, month, day = date_part.split('-')
                        appt_date_str = f"{day.zfill(2)}/{month.zfill(2)}/{year}"
                    else:
                        appt_date_str = ""
                    
                    # Seçilen tarihle karşılaştır ve yalnızca 'Bekleniyor' durumundakileri göster
                    if appt_date_str == selected_date_str and appointment.get("status") == "Bekleniyor":
                        filtered_appointments.append(appointment)
                except Exception as e:
                    print(f"Tarih parse hatası: {e}, date_time: {date_time_str}")
                    continue
            
            if not filtered_appointments:
                # Seçilen tarih için randevu yoksa mesaj göster
                self.no_appointment_label = tk.Label(self.schedule_content_frame, 
                                                    text=f"{selected_date_str} tarihi için randevu bulunmuyor.", 
                                                    font=("Arial", 12), bg="white", fg="#7f8c8d")
                self.no_appointment_label.pack(expand=True)
            else:
                # Randevuları göster (saate göre sırala)
                def sort_by_time(apt):
                    date_time_str = apt["date_time"]
                    try:
                        if ' ' in date_time_str:
                            time_part = date_time_str.split(' ')[1]
                            hour, minute = time_part.split(':')
                            return int(hour) * 60 + int(minute)
                        return 0
                    except:
                        return 0
                
                filtered_appointments.sort(key=sort_by_time)
                
                for i, appointment in enumerate(filtered_appointments):
                    # Her randevu için bir satır oluştur
                    row_frame = tk.Frame(self.schedule_content_frame, bg="white", relief=tk.SOLID, bd=1)
                    row_frame.pack(fill=tk.X, padx=10, pady=1)
                    
                    # Satıra tıklama olayı ekle (randevu seçimi için)
                    def on_row_click(event, apt=appointment):
                        # Seçili randevuyu kaydet
                        self.selected_appointment = apt
                        # Silme butonunu aktif et
                        if hasattr(self, 'delete_appointment_button'):
                            self.delete_appointment_button.config(state=tk.NORMAL)
                        # Satırı vurgula (seçili görünsün)
                        for widget in self.schedule_content_frame.winfo_children():
                            if isinstance(widget, tk.Frame):
                                widget.config(bg="white")
                        row_frame.config(bg="#e8f4f8")
                    
                    row_frame.bind("<Button-1>", on_row_click)
                    row_frame.configure(cursor="hand2")
                    
                    # Tarih/Saat - başlıkla aynı genişlik (sadece saat göster, tarih zaten seçili)
                    date_time_str = appointment["date_time"]
                    time_only = ""
                    if ' ' in date_time_str:
                        time_only = date_time_str.split(' ')[1]
                    else:
                        time_only = date_time_str
                    
                    time_label = tk.Label(row_frame, text=time_only, 
                                        font=("Arial", 10), bg="white", fg="#2c3e50", width=15, anchor="w")
                    time_label.pack(side=tk.LEFT, padx=5, pady=5)
                    time_label.bind("<Button-1>", lambda e, apt=appointment: on_row_click(e))
                    
                    # Danışan Adı (mavi ve tıklanabilir) - başlıkla aynı genişlik
                    client_label = tk.Label(row_frame, text=appointment["client_name"], 
                                          font=("Arial", 10), bg="white", fg="#3498db", 
                                          width=19, anchor="w", cursor="hand2")
                    client_label.pack(side=tk.LEFT, padx=5, pady=5)
                    client_label.bind("<Button-1>", lambda e, apt=appointment: on_row_click(e))
                    
                    # Diyetisyen - başlıkla aynı genişlik
                    dietitian_label = tk.Label(row_frame, text=appointment["dietitian"], 
                                             font=("Arial", 10), bg="white", fg="#2c3e50", 
                                             width=15, anchor="w", cursor="hand2")
                    dietitian_label.pack(side=tk.LEFT, padx=5, pady=5)
                    dietitian_label.bind("<Button-1>", lambda e, apt=appointment: on_row_click(e))
                    
                    # Durum - başlıkla aynı genişlik
                    status_label = tk.Label(row_frame, text=appointment["status"], 
                                          font=("Arial", 10), bg="white", fg="#27ae60", 
                                          width=12, anchor="w", cursor="hand2")
                    status_label.pack(side=tk.LEFT, padx=5, pady=5)
                    status_label.bind("<Button-1>", lambda e, apt=appointment: on_row_click(e))
                    
                    # Yeni Tarih butonu
                    client_name = appointment["client_name"]
                    dietitian = appointment["dietitian"]
                    new_date_button = tk.Button(row_frame, text="Yeni Tarih", 
                                               font=("Arial", 9), bg="#3498db", fg="white",
                                               width=10, relief=tk.FLAT,
                                               command=lambda cn=client_name, dt=dietitian: self.show_new_appointment_dialog(cn, dt))
                    new_date_button.pack(side=tk.LEFT, padx=5, pady=5)
        except Exception as e:
            print(f"Çizelge güncelleme hatası: {e}")

    def clean_old_appointments(self):
        """Eski tarihli randevuları temizle (1 gün öncesi)"""
        from datetime import datetime, timedelta
        
        try:
            # Bugünün tarihini al
            today = datetime.now().date()
            
            # Eski randevuları filtrele (bugünden önceki tarihler)
            old_count = len(self.daily_schedule_data)
            self.daily_schedule_data = [
                appointment for appointment in self.daily_schedule_data
                if self.is_appointment_today_or_future(appointment["date_time"], today)
            ]
            new_count = len(self.daily_schedule_data)
            
            # Veritabanından da eski randevuları sil
            if old_count != new_count:
                self.delete_old_appointments_from_db(today)
            
            print(f"Eski randevular temizlendi. Kalan randevu sayısı: {len(self.daily_schedule_data)}")
            
        except Exception as e:
            print(f"Eski randevu temizleme hatası: {e}")

    def delete_old_appointments_from_db(self, today):
        """Veritabanından eski tarihli randevuları sil"""
        try:
            cursor = self.conn.cursor()
            
            # Bugünden önceki tarihlerdeki randevuları sil
            cursor.execute('''
                DELETE FROM gunluk_cizelge 
                WHERE date(tarih_saat) < date(?)
            ''', (today.strftime("%Y-%m-%d"),))
            
            self.conn.commit()
            print(f"Veritabanından eski randevular silindi")
            
        except Exception as e:
            print(f"Veritabanından eski randevu silme hatası: {e}")

    def show_date_picker_for_schedule(self):
        """Günlük çizelge için tarih seçici penceresi"""
        picker_window = tk.Toplevel(self.root)
        picker_window.title("Tarih Seç")
        picker_window.geometry("300x150")
        picker_window.configure(bg="white")
        picker_window.transient(self.root)
        picker_window.grab_set()
        
        tk.Label(picker_window, text="Tarih Seçin (gg/aa/yyyy)", 
                font=("Arial", 12, "bold"), bg="white", fg="#2c3e50").pack(pady=15)
        
        date_entry = tk.Entry(picker_window, font=("Arial", 12), width=15)
        date_entry.pack(pady=10)
        
        # Mevcut tarihi göster
        current_date = getattr(self, 'selected_schedule_date', date.today())
        date_entry.insert(0, current_date.strftime("%d/%m/%Y"))
        date_entry.select_range(0, tk.END)
        date_entry.focus_set()
        
        def apply_date():
            try:
                date_str = date_entry.get().strip()
                # Tarih formatını parse et (dd/mm/yyyy)
                day, month, year = date_str.split('/')
                selected = date(int(year), int(month), int(day))
                self.selected_schedule_date = selected
                
                # Tarih label'ını güncelle
                if hasattr(self, 'schedule_date_label'):
                    self.schedule_date_label.config(text=selected.strftime("%d/%m/%Y"))
                
                # Çizelgeyi güncelle
                self.update_daily_schedule_display()
                picker_window.destroy()
            except Exception as e:
                messagebox.showerror("Hata", f"Geçersiz tarih formatı!\nLütfen gg/aa/yyyy formatında girin.\nÖrnek: 01/10/2025")
        
        btn_frame = tk.Frame(picker_window, bg="white")
        btn_frame.pack(pady=10)
        
        tk.Button(btn_frame, text="Tamam", bg="#27ae60", fg="white",
                 font=("Arial", 10, "bold"), padx=15, pady=5,
                 command=apply_date).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame, text="İptal", bg="#95a5a6", fg="white",
                 font=("Arial", 10, "bold"), padx=15, pady=5,
                 command=picker_window.destroy).pack(side=tk.LEFT, padx=5)
        
        # Enter tuşu ile onayla
        picker_window.bind("<Return>", lambda e: apply_date())
    
    def is_appointment_today_or_future(self, date_time_str, today):
        """Randevunun bugün veya gelecekte olup olmadığını kontrol et"""
        try:
            # Tarih formatını parse et (dd/mm/yyyy HH:MM)
            if ' ' in date_time_str:
                date_part, time_part = date_time_str.split(' ', 1)
            else:
                date_part = date_time_str
                time_part = "00:00"
            
            # Tarih formatını dönüştür (dd/mm/yyyy -> yyyy-mm-dd)
            day, month, year = date_part.split('/')
            appointment_date = datetime.strptime(f"{year}-{month}-{day}", "%Y-%m-%d").date()
            
            # Bugün veya gelecekte mi kontrol et
            return appointment_date >= today
            
        except Exception as e:
            print(f"Tarih kontrol hatası: {e}")
            return True  # Hata durumunda randevuyu koru

    def load_daily_schedule_from_db(self):
        """Veritabanından günlük çizelge verilerini yükle"""
        from datetime import datetime, date
        
        try:
            # Bugünün tarihini al
            today = date.today()
            
            # Eğer son temizleme bugün yapılmadıysa, eski randevuları temizle
            if self.last_cleanup_date != today:
                self.daily_cleanup_old_appointments()
                self.last_cleanup_date = today
            
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT danisan_adi, diyetisyen, tarih_saat, durum 
                FROM gunluk_cizelge 
                ORDER BY olusturma_tarihi DESC
            ''')
            
            appointments = cursor.fetchall()
            
            # Veritabanından gelen verileri formatla
            self.daily_schedule_data = []
            for appointment in appointments:
                danisan_adi, diyetisyen, tarih_saat, durum = appointment
                # Ekranda dd/mm/yyyy göster; DB ISO saklıyor olabilir
                display_dt = tarih_saat
                try:
                    # tarih_saat "yyyy-mm-dd HH:MM" ise çevir
                    if ' ' in tarih_saat:
                        dpart, tpart = tarih_saat.split(' ', 1)
                    else:
                        dpart, tpart = tarih_saat, "00:00"
                    if '-' in dpart:  # ISO
                        y, m, d = dpart.split('-')
                        display_dt = f"{d}/{m}/{y} {tpart}".strip()
                except Exception:
                    display_dt = tarih_saat
                self.daily_schedule_data.append({
                    "date_time": display_dt,
                    "client_name": danisan_adi,
                    "dietitian": diyetisyen,
                    "status": durum
                })
            
            print(f"Veritabanından {len(self.daily_schedule_data)} randevu yüklendi")
            
        except Exception as e:
            print(f"Günlük çizelge yükleme hatası: {e}")
            # Hata durumunda boş liste
            self.daily_schedule_data = []

    def daily_cleanup_old_appointments(self):
        """Günde 1 kez eski randevuları temizle (otomatik)"""
        from datetime import datetime, date
        
        try:
            # Bugünün tarihini al
            today = date.today()
            
            # Eski randevuları say
            old_count = len(self.daily_schedule_data)
            
            # Eski randevuları filtrele (bugünden önceki tarihler)
            self.daily_schedule_data = [
                appointment for appointment in self.daily_schedule_data
                if self.is_appointment_today_or_future(appointment["date_time"], today)
            ]
            new_count = len(self.daily_schedule_data)
            
            # Veritabanından da eski randevuları sil
            if old_count != new_count:
                self.delete_old_appointments_from_db(today)
                print(f"Günlük temizleme: {old_count - new_count} eski randevu silindi. Kalan: {new_count}")
            else:
                print("Günlük temizleme: Silinecek eski randevu bulunamadı.")
                
        except Exception as e:
            print(f"Günlük temizleme hatası: {e}")

    def delete_selected_appointment(self):
        """Seçili randevuyu sil"""
        if not self.selected_appointment:
            messagebox.showwarning("Uyarı", "Lütfen silmek için bir randevu seçin!")
            return
        
        # Onay mesajı
        client_name = self.selected_appointment["client_name"]
        date_time = self.selected_appointment["date_time"]
        result = messagebox.askyesno("Randevu Sil", 
                                   f"{client_name} için {date_time} tarih/saatindeki randevu silinecek.\n\nEmin misiniz?")
        
        if result:
            try:
                # Veritabanından sil
                cursor = self.conn.cursor()
                
                # Tarih/saat formatını veritabanı formatına çevir
                # appointment["date_time"] formatı: "dd/mm/yyyy HH:MM" veya "yyyy-mm-dd HH:MM"
                # Veritabanında format: "yyyy-mm-dd HH:MM"
                date_time_str = date_time
                db_date_time = None
                
                if ' ' in date_time_str:
                    date_part, time_part = date_time_str.split(' ', 1)
                    if '/' in date_part:
                        # dd/mm/yyyy formatı -> yyyy-mm-dd
                        day, month, year = date_part.split('/')
                        iso_date = f"{year}-{month.zfill(2)}-{day.zfill(2)}"
                        db_date_time = f"{iso_date} {time_part}"
                    else:
                        # Zaten yyyy-mm-dd formatında
                        db_date_time = date_time_str
                else:
                    db_date_time = date_time_str
                
                # Veritabanından sil - danışan adı ve tarih/saat eşleşmesi ile
                if db_date_time:
                    cursor.execute('''
                        DELETE FROM gunluk_cizelge 
                        WHERE danisan_adi = ? AND tarih_saat = ?
                    ''', (client_name, db_date_time))
                
                self.conn.commit()
                
                # Listedeki verilerden de sil
                self.daily_schedule_data = [
                    apt for apt in self.daily_schedule_data 
                    if not (apt["client_name"] == client_name and apt["date_time"] == date_time)
                ]
                
                # Seçili randevuyu temizle
                self.selected_appointment = None
                
                # Butonu tekrar disabled yap
                self.delete_appointment_button.config(state=tk.DISABLED)
                
                # Çizelgeyi güncelle
                self.update_daily_schedule_display()
                
                messagebox.showinfo("Başarılı", f"{client_name} için randevu silindi!")
                # Günlüğe yaz
                try:
                    self.log_event("appointment_delete", f"{client_name} - {date_time}")
                except Exception:
                    pass
                
            except Exception as e:
                messagebox.showerror("Hata", f"Randevu silinirken hata oluştu: {e}")
                print(f"Randevu silme hatası: {e}")

    def manual_clean_old_appointments(self):
        """Manuel olarak eski randevuları temizle"""
        from datetime import datetime
        
        try:
            # Onay mesajı göster
            result = messagebox.askyesno("Eski Randevuları Temizle", 
                                       "Bugünden önceki tarihlerdeki tüm randevular silinecek. Emin misiniz?")
            
            if result:
                # Bugünün tarihini al
                today = datetime.now().date()
                
                # Eski randevuları say
                old_count = len(self.daily_schedule_data)
                
                # Eski randevuları filtrele (bugünden önceki tarihler)
                self.daily_schedule_data = [
                    appointment for appointment in self.daily_schedule_data
                    if self.is_appointment_today_or_future(appointment["date_time"], today)
                ]
                new_count = len(self.daily_schedule_data)
                
                # Veritabanından da eski randevuları sil
                if old_count != new_count:
                    self.delete_old_appointments_from_db(today)
                    # Çizelgeyi güncelle
                    self.update_daily_schedule_display()
                    
                    messagebox.showinfo("Başarılı", 
                                      f"{old_count - new_count} eski randevu silindi.\nKalan randevu sayısı: {new_count}")
                else:
                    messagebox.showinfo("Bilgi", "Silinecek eski randevu bulunamadı.")
                    
        except Exception as e:
            print(f"Manuel temizleme hatası: {e}")
            messagebox.showerror("Hata", f"Eski randevular temizlenirken hata oluştu: {e}")

    def show_new_appointment_dialog(self, client_name, dietitian):
        """Danışan için yeni randevu tarihi seçme penceresi"""
        dialog = tk.Toplevel(self.root)
        dialog.title(f"Yeni Randevu - {client_name}")
        dialog.geometry("450x320")
        dialog.configure(bg="#f8f9fa")
        dialog.transient(self.root)
        dialog.grab_set()
        
        # Üst başlık çubuğu
        header_frame = tk.Frame(dialog, bg="#3498db", height=50)
        header_frame.pack(fill=tk.X)
        header_frame.pack_propagate(False)
        
        title_label = tk.Label(header_frame, text=f"📅 Yeni Randevu", 
                               font=("Arial", 14, "bold"), 
                               bg="#3498db", fg="white")
        title_label.pack(expand=True, pady=10)
        
        # Ana içerik alanı
        main_frame = tk.Frame(dialog, bg="#f8f9fa")
        main_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        # Kart benzeri form alanı
        form_card = tk.Frame(main_frame, bg="white", bd=1, relief=tk.SOLID)
        form_card.pack(fill=tk.BOTH, expand=True)
        
        form_frame = tk.Frame(form_card, bg="white")
        form_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        # Danışan bilgisi
        client_info = tk.Label(form_frame, text=f"Danışan: {client_name}", 
                              font=("Arial", 11), bg="white", fg="#7f8c8d")
        client_info.pack(anchor="w", pady=(0, 12))
        
        # Tarih seçimi
        date_label = tk.Label(form_frame, text="Randevu Tarihi:", 
                             font=("Arial", 11, "bold"), bg="white", fg="#2c3e50")
        date_label.pack(anchor="w", pady=(0, 5))
        
        date_frame = tk.Frame(form_frame, bg="white")
        date_frame.pack(fill=tk.X, pady=(0, 12))
        
        date_entry = tk.Entry(date_frame, font=("Arial", 11), width=22)
        date_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=8)
        date_entry.insert(0, "gg/aa/yyyy")
        date_entry.configure(fg="#999", relief=tk.SOLID, bd=1)
        
        calendar_btn = tk.Label(date_frame, text="📅", font=("Arial", 12), 
                               bg="#ecf0f1", cursor="hand2", padx=6)
        calendar_btn.pack(side=tk.LEFT, padx=(6, 0))
        
        def on_focus_in_date(event):
            if date_entry.get() == "gg/aa/yyyy":
                date_entry.delete(0, tk.END)
                date_entry.configure(fg="#000")
        
        def on_focus_out_date(event):
            if not date_entry.get():
                date_entry.insert(0, "gg/aa/yyyy")
                date_entry.configure(fg="#999")
        
        date_entry.bind("<FocusIn>", on_focus_in_date)
        date_entry.bind("<FocusOut>", on_focus_out_date)
        
        # Saat seçimi
        time_label = tk.Label(form_frame, text="Randevu Saati:", 
                             font=("Arial", 11, "bold"), bg="white", fg="#2c3e50")
        time_label.pack(anchor="w", pady=(0, 5))
        
        time_slots = ["Seçiniz", "09:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00", "16:00", "17:00"]
        time_var = tk.StringVar()
        time_combobox = ttk.Combobox(form_frame, textvariable=time_var, 
                                     values=time_slots, state="readonly", 
                                     font=("Arial", 11), width=25)
        time_combobox.set("Seçiniz")
        time_combobox.pack(fill=tk.X, pady=(0, 15))
        
        def save_new_appointment():
            randevu_tarihi = date_entry.get().strip()
            randevu_saati = time_var.get().strip()
            
            # Placeholder kontrolü
            if randevu_tarihi == "gg/aa/yyyy" or not randevu_tarihi:
                messagebox.showerror("Hata", "Lütfen randevu tarihi girin!")
                return
            
            if randevu_saati == "Seçiniz" or not randevu_saati:
                messagebox.showerror("Hata", "Lütfen randevu saati seçin!")
                return
            
            try:
                # Tarih formatını düzelt (gg/aa/yyyy -> yyyy-mm-dd)
                tarih_formatli = randevu_tarihi
                if "/" in randevu_tarihi:
                    tarih_parcalar = randevu_tarihi.split("/")
                    if len(tarih_parcalar) == 3:
                        gun, ay, yil = tarih_parcalar
                        tarih_formatli = f"{yil}-{ay.zfill(2)}-{gun.zfill(2)}"
                
                # Yeni randevuyu kaydet
                if not self.add_client_to_daily_schedule(client_name, dietitian, tarih_formatli, randevu_saati):
                    # Randevu eklenemedi (mükerrer randevu var), dialog açık kalsın
                    return
                
                # Veritabanından çizelgeyi yeniden yükle
                self.load_daily_schedule_from_db()
                
                # Eklenen randevunun tarihine geç ve çizelgeyi o tarihe göre göster
                try:
                    # Tarihi parse et (gg/aa/yyyy formatından)
                    if "/" in randevu_tarihi:
                        tarih_parcalar = randevu_tarihi.split("/")
                        if len(tarih_parcalar) == 3:
                            gun, ay, yil = tarih_parcalar
                            new_appointment_date = date(int(yil), int(ay), int(gun))
                            
                            # Seçilen tarihi güncelle
                            self.selected_schedule_date = new_appointment_date
                            
                            # Tarih label'ını güncelle
                            if hasattr(self, 'schedule_date_label'):
                                self.schedule_date_label.config(text=new_appointment_date.strftime("%d/%m/%Y"))
                except Exception as parse_error:
                    print(f"Tarih parse hatası: {parse_error}")
                
                messagebox.showinfo("Başarılı", f"{client_name} için yeni randevu kaydedildi!\nTarih: {randevu_tarihi} {randevu_saati}")
                dialog.destroy()
                
                # Çizelgeyi güncelle (günlük danışan çizelgesinde yeni randevu görünsün)
                self.update_daily_schedule_display()
                
            except Exception as e:
                messagebox.showerror("Hata", f"Randevu kaydedilirken hata oluştu: {e}")
        
        # Ayırıcı çizgi
        separator = tk.Frame(form_frame, bg="#ecf0f1", height=1)
        separator.pack(fill=tk.X, pady=(8, 12))
        
        # Yeni Randevu Ekle butonu (büyük ve öne çıkan - form içinde)
        add_btn = tk.Button(form_frame, text="➕ Yeni Randevu Ekle", 
                           bg="#3498db", fg="white",
                           font=("Arial", 12, "bold"), padx=20, pady=10,
                           relief=tk.FLAT, cursor="hand2",
                           command=save_new_appointment)
        add_btn.pack(fill=tk.X, pady=(0, 8))
        
        # Alt butonlar
        btn_frame = tk.Frame(form_frame, bg="white")
        btn_frame.pack(fill=tk.X)
        
        # Kaydet butonu
        save_btn = tk.Button(btn_frame, text="💾 Kaydet", 
                            bg="#27ae60", fg="white",
                            font=("Arial", 10, "bold"), padx=15, pady=8,
                            relief=tk.FLAT, cursor="hand2",
                            command=save_new_appointment)
        save_btn.pack(side=tk.LEFT, padx=(0, 5), expand=True, fill=tk.X)
        
        # İptal butonu
        cancel_btn = tk.Button(btn_frame, text="✖️ İptal", 
                              bg="#95a5a6", fg="white",
                              font=("Arial", 10, "bold"), padx=15, pady=8,
                              relief=tk.FLAT, cursor="hand2",
                              command=dialog.destroy)
        cancel_btn.pack(side=tk.LEFT, expand=True, fill=tk.X)
        
        # Enter tuşu ile kaydet
        dialog.bind("<Return>", lambda e: save_new_appointment())
        
        # Odak tarih alanına
        date_entry.focus_set()


# Ana uygulama başlatma kodu
if __name__ == "__main__":
    root = tk.Tk()

    def start_main_app(username: str):
        # Giriş sonrası ana uygulamayı başlat
        app = DietApp(root, current_username=username)

    # Eğer daha önce hatırlanan kullanıcı varsa, doğrudan ana uygulamaya geç
    try:
        remember_path = os.path.join(os.path.dirname(__file__), "remember.json")
        if os.path.exists(remember_path):
            with open(remember_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                saved_username = data.get("username")
                if saved_username:
                    start_main_app(saved_username)
                else:
                    LoginWindow(root, on_success_callback=start_main_app)
        else:
            LoginWindow(root, on_success_callback=start_main_app)
    except Exception:
        LoginWindow(root, on_success_callback=start_main_app)
    root.mainloop()
