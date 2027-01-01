(function () {
  "use strict";

  /* ============================================================
     SETTINGS
     ============================================================ */
  var CFG = { IDLE_MS: 30 * 60 * 1000, POLL_MS: 5000, MIN_PASSWORD: 12, MAX_SLOTS: 10, MAX_RESTART: 10080 };
  var IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  var HOST = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  var USER = /^[A-Za-z0-9_.-]{3,32}$/;

  /* ============================================================
     TRANSLATIONS (English / Persian)
     ============================================================ */
  var STR = {
    en: {
      welcome: "Welcome to Hakhamaneh", login_sub: "Sign in to continue", username: "Username", password: "Password",
      username_ph: "Username", password_ph: "Password", show: "Show", hide: "Hide", sign_in: "Sign In", signing_in: "Signing in…",
      enter_user: "Enter your username.", enter_pass: "Enter your password.", unreachable: "The panel server is unreachable.",
      expired: "Your session has expired. Please sign in again.", signed_out: "You have been signed out.",
      idle_out: "You were signed out after 30 minutes of inactivity.",
      bad_login: "Incorrect username or password.", too_many: "Too many failed attempts. Try again in a minute.",
      nav_dashboard: "Dashboard", nav_tunnels: "Tunnels", nav_settings: "Settings", nav_about: "About", logout: "Sign out",
      lang_btn: "فارسی", check_now: "Check now", last_checked: "Last checked", never: "Not checked yet",
      stat_online: "Servers online", stat_latency: "Average latency", stat_running: "Tunnels running", stat_total: "Configured tunnels",
      all_up: "All servers reachable", no_status: "No status yet.", live_res: "Live resources", live_sub: "Real-time usage of this server, smoothed for a steady view", live_badge: "Live", updated: "Updated", waiting: "Waiting for data…", this_server: "This server", iran_server: "Iran server", eu_server: "EU server", no_peers: "No other servers are connected.", chart_aria: "CPU and memory usage over time", trend_up: "Rising", trend_down: "Falling", trend_steady: "Steady", legend_hint: "Last 3 minutes",
      running: "Running", stopped: "Stopped", online: "Online", offline: "Offline", latency: "Latency", cpu: "CPU",
      ram: "Memory", disk: "Disk", no_metrics: "Live resource data is shown only for this server.",
      not_answering: "Did not answer the last check.", tunnels: "Tunnels", tunnels_hint: "Start, stop and view logs",
      col_tunnel: "Tunnel", col_role: "Role", col_target: "Target", col_ports: "Bridge / Sync", col_restart: "Restart every",
      col_status: "Status", col_actions: "Actions", start: "Start", stop: "Stop", restart: "Restart", logs: "Logs",
      edit: "Edit", delete: "Delete", no_tunnels: "No tunnels yet. Create your first tunnel on the Tunnels page.", role_eu: "EU", role_iran: "Iran",
      auto_from_eu: "Auto-sync from EU", ports_prefix: "Ports ", minutes_off: "Off", minutes_suffix: " min",
      new_tunnel: "New tunnel", edit_tunnel: "Edit tunnel", setup_hint: "Choose the server role and enter the connection details.",
      setup_edit_hint: "If the tunnel is running, it restarts immediately after saving.", server_role: "Server role",
      role_eu_opt: "EU server (connects out)", role_iran_opt: "Iran server (receives)", iran_ip: "Iran server IP",
      bridge: "Bridge port", sync: "Sync port", auto_sync: "Take ports automatically from the EU server",
      ports_lbl: "Ports to forward (comma separated)", restart_lbl: "Scheduled restart every (minutes)",
      restart_hint: "A brief reconnect. 0 = off.", secret_lbl: "Tunnel secret", secret_hint: "The same secret on both servers. It protects the bridge and sync ports from strangers. Use Generate on one server, then paste the same value on the other.", secret_ph: "At least 16 characters", generate: "Generate", e_secret: "Enter a secret of 16 to 128 characters (letters, digits and . _ ~ + / = : -).", corrupt: "Settings damaged", waiting_panel: "Waiting for the panel at the new address…", state_failed: "Could not load the panel data. Try signing in again.", save_start: "Save and start", save: "Save", cancel: "Cancel",
      saved: "Saved.", saved_started: "Saved and started.", saved_no_start: "Saved, but it did not start: ",
      done_start: "Started", done_stop: "Stopped", done_restart: "Restarted", done_delete: "Deleted",
      e_ip: "Enter a valid IPv4 address.", e_port: "Enter a port from 1 to 65535.", e_port80: "Port 80 is reserved for certificate issuance and renewal.", e_same: "Sync port must differ from the bridge port.",
      e_ports: "Enter at least one port.", e_conflict: "Port {p} conflicts with the bridge or sync port.",
      e_used: "Port {p} is already used by {who}.", e_restart: "Enter a number from 0 to 10080.", e_full: "All slots for this role are in use.",
      settings_addr: "Panel address", addr_lbl: "Domain or IP address",
      addr_hint: "Use a domain whose A record points to this server (port 80 must be free so a trusted certificate can be issued automatically), or the server IPv4 address (self-signed certificate, browser warning). You will need to sign in again at the new address.",
      save_addr: "Save address", e_addr: "Enter a valid domain or IPv4 address.", addr_saved: "Panel address saved.", port_lbl: "Panel port", port_hint: "Use any port except 80. After a port change, allow it in your firewall; the panel restarts and your browser is redirected automatically.", e_panel_port: "Enter a port between 1 and 65535, except 80.", c_addr_full: "The panel will be reachable at {a}:{p}.", nothing_changed: "Nothing to change.", domain_wait: "Issuing the certificate. This can take a few minutes…", domain_failed: "The certificate could not be issued.", domain_timeout: "Still waiting. Check the status again shortly.", port_restarting: "The panel is restarting on port {p}. Redirecting…", redirecting: "Redirecting to the new address…", disable_bbr: "Disable BBR", c_untune_t: "Disable BBR?", c_untune_b: "The server returns to the standard congestion control (cubic). The buffer settings are kept.",
      c_addr_t: "Change panel address?", c_addr_b: "The panel will be reachable at {a} from now on.",
      account: "Administrator account", username_lbl: "Username", cur_pw: "Current password",
      new_pw: "New password (leave empty to keep it)", conf_pw: "Confirm new password", save_account: "Save account",
      account_hint: "You will be signed out after saving.",
      e_user: "Use 3 to 32 letters, digits, dot, dash or underscore.", e_cur: "Enter your current password.",
      e_newpw: "The new password must be at least 12 characters.", e_same_pw: "The new password must differ from the current one.",
      e_match: "The passwords do not match.", account_saved: "Account updated. Sign in with the new details.",
      c_acc_t: "Update the account?", c_acc_b: "You will be signed out and must sign in with the new details.",
      tuning: "Server tuning", bbr_yes: "BBR congestion control is available on this server.", bbr_no: "BBR is not active on this server. Apply will try to enable it.", tuning_running: "Applying the network settings…",
      bbr_on: "BBR active", bbr_off: "BBR not active", apply_tuning: "Enable BBR", tuning_done: "Tuning applied.",
      c_tune_t: "Apply network tuning?", c_tune_b: "Enables BBR. If the kernel module is missing, its package is installed first. This can take a few minutes.",
      reconn_title: "Auto-reconnect", reconn_lbl: "Reconnect failed tunnels automatically (checked every 20 seconds)",
      save_reconnect: "Save", reconnect_saved: "Auto-reconnect setting saved.",
      about: "About", about_desc: "Hakhamaneh Tunnel is a reverse-tunnel manager for an EU server and an Iran server, managed through a secure web control panel.",
      version: "Version", channel: "Channel", contact: "Contact", join_channel: "Join the channel",
      thanks: "Thank you for using Hakhamaneh Tunnel.",
      c_del_t: "Delete {x}?", c_del_b: "Its saved settings will be removed and the running session stopped.", delete_ok: "Delete",
      confirm: "Confirm", logs_t: "Logs · {x}", loading: "Loading…", no_output: "No output yet.", reload: "Reload", done: "Done",
      req_failed: "Request failed.", search_ph: "Search tunnels…", no_results: "No tunnel matches your search.",
      motto: "Power • Security • Connection", banner_quote: "A road to freedom,\nfrom the heart of history to the future",
      about_motto: "An experience of today, with the authenticity of ancient Persia",
      feat_security: "Security", feat_speed: "Speed", feat_stability: "Stability", feat_trust: "Trust",
      sub_dashboard: "Servers and tunnels at a glance", sub_tunnels: "Manage the tunnels between the Iran and EU servers",
      sub_settings: "Panel address, administrator account and server tuning", sub_about: "About Hakhamaneh Tunnel",
      menu: "Menu", sections: "Sections", language: "Language", close: "Close",
      c_secret_t: "Replace the current secret?", c_secret_b: "A new secret will replace the one in the field. The same secret must be set on the other server.",
      col_peer: "Connected server", col_public: "Forwarded ports", peer_connected: "Peer connected", peer_waiting: "Waiting for peer",
      secret_set: "Secret set", secret_missing: "No secret", public_none: "None yet", pool_conns: "{n} pooled connections",
      conflict_port: "Port {p} is already forwarded by {who}; this tunnel cannot forward it until that tunnel stops or the service port changes.",
      conflict_external: "Port {p} is used by another service on this server; this tunnel cannot forward it.",
      stat_peers: "Peers connected", stat_conflicts: "Port conflicts", health_t: "Tunnel health",
      health_hint: "Each tunnel on its own: peer, forwarded ports and conflicts",
      multi_hint: "Several EU servers to one Iran server: create one tunnel per EU server. Each tunnel needs its own bridge/sync ports (suggested automatically) and the same secret on both of its sides. If two EU servers run a service on the same port (for example 443), only one tunnel can forward that port on the Iran server; the panel marks the conflict on the other tunnel instead of failing silently.",
      empty_guide: "No tunnels yet. On the Iran server create an Iran tunnel, then on the EU server create an EU tunnel with the same bridge/sync ports and the same secret. Repeat with a new tunnel (new bridge/sync ports) for every extra EU server.",
      restart_every: "Restart every {n} min", live_stale: "Offline", public_on_iran: "On the Iran server", pw_hint: "At least 12 characters.", copy: "Copy", copied: "Copied.",
      nav_random: "Random Tunnel", sub_random: "Twelve connection paths, the best one chosen automatically, with failover when the active path breaks",
      rnd_intro_t: "How the Random Tunnel works",
      rnd_intro: "Instead of relying on one fixed path, the Random Tunnel tests all twelve connection paths between the Iran server and the foreign server, measures the speed and stability of each, and sends traffic over the best one. If the active path drops or its quality falls, the tunnel moves to the next healthy path on its own, with no manual reconfiguration.",
      rnd_new: "New Random Tunnel", rnd_edit: "Edit Random Tunnel",
      rnd_setup_hint: "Create it on the Iran server first, copy the pairing code, then paste it on the foreign server.",
      rnd_edit_hint: "A change to the secret or the base port must be applied identically on both servers.",
      rnd_name: "Tunnel name", rnd_name_ph: "For example: Germany 1",
      rnd_name_hint: "The name shown in the tunnel list and in the logs.", e_rnd_name: "Enter a name for the tunnel (up to 48 characters).", e_secret_crypto: "Secure random generation is not available in this browser; type a secret of at least 16 characters yourself.",
      rnd_role_iran_opt: "Iran server (tests the paths, starts the connection)",
      rnd_role_eu_opt: "Foreign server (listens on the twelve paths)",
      rnd_peer: "Foreign server address",
      rnd_peer_hint: "The foreign server's IP address or domain. The Iran server tests all twelve paths to this address.",
      e_rnd_peer: "Enter a valid IP address or domain for the foreign server.",
      rnd_base: "Base port",
      rnd_base_hint: "Twelve consecutive ports from the base port are used: TCP on base, +1, +3, +5, +6, +7, +8, +9 and +11, and UDP on +2, +4 and +10. These twelve ports must be open in the foreign server's firewall.",
      e_rnd_base: "Choose a base port so all twelve ports (base to base+11) fall between 1 and 65535.",
      e_rnd_base80: "One of the twelve ports in this range is port 80, which is reserved for certificate issuance and renewal. Choose a different base port.",
      rnd_secret_hint: "The same secret on both servers; all twelve paths authenticate with it. Pasting the pairing code on the foreign server fills it in automatically.",
      e_rnd_secret: "The secret must be between 16 and 128 characters.",
      rnd_auto_sync: "Take the forwarded ports automatically from the foreign server",
      rnd_manual_ports: "Forwarded ports, entered manually (comma separated)",
      rnd_manual_hint: "Service ports opened on the Iran server and forwarded to the foreign server, for example 443, 2083.",
      e_rnd_manual: "Enter at least one valid forwarded port, or turn auto-sync on.",
      e_rnd_manual_conflict: "Port {p} falls inside the Random Tunnel's twelve-port range and cannot be a forwarded port.",
      rnd_pairing_lbl: "Pairing code from the Iran server",
      rnd_pairing_hint: "Paste the code shown when the tunnel was created on the Iran server; the secret and base port are filled in automatically.",
      rnd_pairing_ph: "Paste the pairing code here (HTR1.…)", rnd_pairing_apply: "Read the code",
      e_rnd_pairing: "That pairing code is not valid. Copy the complete code from the Iran server's panel and paste it again.",
      rnd_pairing_filled: "Secret and base port filled in from the pairing code. Now save and start the tunnel.",
      rnd_code_t: "Pairing code for this tunnel",
      rnd_code_hint: "Paste this code on the foreign server, in the Random Tunnel section's pairing-code field, so the secret and base port are set automatically. Treat the code like a password and do not share it.",
      rnd_copy_code: "Copy pairing code", rnd_copy_failed: "Copy failed; select the code and copy it manually.",
      rnd_list_t: "Random Tunnels", rnd_list_hint: "Each tunnel and its twelve paths; this page refreshes itself.",
      rnd_empty_t: "No Random Tunnel has been created yet",
      rnd_step1: "On the Iran server, create a Random Tunnel in this section with the Iran-server role and enter the foreign server's address.",
      rnd_step2: "After saving, a pairing code is shown; copy it.",
      rnd_step3: "On the foreign server, create a Random Tunnel with the foreign-server role and paste the pairing code, so the secret and base port fill in automatically.",
      rnd_step4: "Start the tunnel on both servers. Starting it on the Iran side tests all twelve paths and activates the best one.",
      rnd_search_ph: "Search Random Tunnels…", rnd_range: "TCP: {tcp} · UDP: {udp}",
      rnd_listens: "Waiting for the Iran server to connect on the twelve paths",
      rnd_active_path: "Active path: {x}", rnd_no_active: "No active path chosen yet",
      rnd_paths_t: "Connection paths", rnd_ping: "Ping", rnd_score: "Score",
      rnd_state_probing: "Testing the paths", rnd_state_connected: "Connected",
      rnd_state_failover: "Failing over to a healthy path", rnd_state_backoff: "Waiting to retry",
      rnd_state_listening: "Listening, ready to connect",
      rnd_path_testing: "Testing", rnd_path_up: "Connected", rnd_path_down: "Down",
      rnd_path_active: "Active path", rnd_path_standby: "Standby", rnd_path_unknown: "Unknown",
      rnd_desc_tcp_mux: "Many connections multiplexed over one TCP path",
      rnd_desc_h2: "Looks like HTTP/2 web traffic, for when raw paths are blocked or throttled",
      rnd_desc_wss: "Secure WebSocket over TLS",
      rnd_desc_grpc: "gRPC framing over HTTP/2, for networks that only pass web services",
      rnd_desc_quic: "Fast QUIC-based path",
      rnd_desc_trojan: "Looks like ordinary HTTPS",
      rnd_desc_noise: "Noise-encrypted TCP",
      rnd_desc_ssh: "SSH channel, for when only SSH is allowed",
      rnd_desc_rudp: "Reliable UDP",
      rnd_desc_shadowsocks: "Lightweight AEAD encryption, for when TLS has trouble on the path",
      rnd_desc_noise_udp: "Noise encryption over UDP, for when TCP suffers loss",
      rnd_desc_tcp: "Direct TCP connection",
      rnd_dash_sub: "{n} of {m} Random Tunnels running", rnd_last_error: "Last error"
    },
    fa: {
      welcome: "به پنل هخامنش خوش آمدید", login_sub: "برای ادامه وارد سامانه شوید", username: "نام کاربری", password: "رمز عبور",
      username_ph: "نام کاربری", password_ph: "رمز عبور", show: "نمایش", hide: "پنهان", sign_in: "ورود", signing_in: "در حال ورود…",
      enter_user: "نام کاربری را وارد کنید.", enter_pass: "رمز عبور را وارد کنید.", unreachable: "سرور پنل در دسترس نیست.",
      expired: "نشست شما منقضی شده است. لطفاً دوباره وارد شوید.", signed_out: "از حساب خارج شدید.",
      idle_out: "به دلیل ۳۰ دقیقه بی‌فعالیتی از حساب خارج شدید.",
      bad_login: "نام کاربری یا رمز عبور اشتباه است.", too_many: "تلاش‌های ناموفق زیاد است. یک دقیقه صبر کنید و دوباره امتحان کنید.",
      nav_dashboard: "داشبورد", nav_tunnels: "تونل‌ها", nav_settings: "تنظیمات", nav_about: "درباره", logout: "خروج",
      lang_btn: "English", check_now: "بررسی اکنون", last_checked: "آخرین بررسی", never: "هنوز بررسی نشده",
      stat_online: "سرورهای آنلاین", stat_latency: "میانگین تأخیر", stat_running: "تونل‌های فعال", stat_total: "تونل‌های تنظیم‌شده",
      all_up: "همه‌ی سرورها در دسترس‌اند", no_status: "هنوز وضعیتی ثبت نشده است.", live_res: "منابع زنده", live_sub: "مصرف لحظه‌ای این سرور", live_badge: "زنده", updated: "به‌روزرسانی", waiting: "در انتظار داده…", this_server: "این سرور", iran_server: "سرور ایران", eu_server: "سرور خارجی", no_peers: "سرور دیگری متصل نیست.", chart_aria: "نمودار مصرف پردازنده و حافظه در طول زمان", trend_up: "در حال افزایش", trend_down: "در حال کاهش", trend_steady: "ثابت", legend_hint: "۳ دقیقه‌ی اخیر",
      running: "فعال", stopped: "متوقف", online: "آنلاین", offline: "آفلاین", latency: "تأخیر", cpu: "پردازنده",
      ram: "حافظه", disk: "دیسک", no_metrics: "اطلاعات منابع فقط برای این سرور نمایش داده می‌شود.",
      not_answering: "در بررسی آخر پاسخی نداد.", tunnels: "تونل‌ها", tunnels_hint: "شروع، توقف و مشاهده‌ی گزارش",
      col_tunnel: "تونل", col_role: "نقش", col_target: "مقصد", col_ports: "Bridge / Sync", col_restart: "راه‌اندازی مجدد هر",
      col_status: "وضعیت", col_actions: "عملیات", start: "شروع", stop: "توقف", restart: "راه‌اندازی مجدد", logs: "گزارش",
      edit: "ویرایش", delete: "حذف", no_tunnels: "هنوز تونلی ساخته نشده است. اولین تونل را در صفحه‌ی تونل‌ها بسازید.", role_eu: "EU", role_iran: "ایران",
      auto_from_eu: "همگام‌سازی خودکار از EU", ports_prefix: "پورت‌ها ", minutes_off: "خاموش", minutes_suffix: " دقیقه",
      new_tunnel: "تونل جدید", edit_tunnel: "ویرایش تونل", setup_hint: "نقش سرور را انتخاب کنید و اطلاعات اتصال را وارد کنید.",
      setup_edit_hint: "اگر تونل فعال باشد، بلافاصله پس از ذخیره دوباره راه‌اندازی می‌شود.", server_role: "نقش سرور",
      role_eu_opt: "سرور خارجی EU (اتصال خروجی)", role_iran_opt: "سرور ایران (دریافت‌کننده)", iran_ip: "آی‌پی سرور ایران",
      bridge: "پورت Bridge", sync: "پورت Sync", auto_sync: "پورت‌ها به‌صورت خودکار از سرور خارجی گرفته شوند",
      ports_lbl: "پورت‌های عبوری (با کاما جدا کنید)", restart_lbl: "راه‌اندازی مجدد زمان‌بندی‌شده (دقیقه)",
      restart_hint: "اتصال مجدد کوتاه. ۰ = خاموش.", secret_lbl: "رمز تونل", secret_hint: "یک رمز یکسان روی هر دو سرور. این رمز پورت‌های Bridge و Sync را از افراد غریبه محافظت می‌کند. روی یک سرور تولید کنید و همان را روی سرور دیگر وارد کنید.", secret_ph: "حداقل ۱۶ کاراکتر", generate: "تولید رمز", e_secret: "رمزی بین ۱۶ تا ۱۲۸ کاراکتر وارد کنید (حرف، عدد و . _ ~ + / = : -).", corrupt: "تنظیمات آسیب دیده", waiting_panel: "در انتظار پنل در آدرس جدید…", state_failed: "اطلاعات پنل بارگذاری نشد. دوباره وارد شوید.", save_start: "ذخیره و شروع", save: "ذخیره", cancel: "انصراف",
      saved: "ذخیره شد.", saved_started: "ذخیره و شروع شد.", saved_no_start: "ذخیره شد، اما شروع نشد: ",
      done_start: "شروع شد", done_stop: "متوقف شد", done_restart: "دوباره راه‌اندازی شد", done_delete: "حذف شد",
      e_ip: "یک آی‌پی IPv4 معتبر وارد کنید.", e_port: "پورتی بین ۱ تا ۶۵۵۳۵ وارد کنید.", e_port80: "پورت ۸۰ برای صدور و تمدید گواهی رزرو شده است.", e_same: "پورت Sync باید با پورت Bridge متفاوت باشد.",
      e_ports: "حداقل یک پورت وارد کنید.", e_conflict: "پورت {p} با پورت Bridge یا Sync تداخل دارد.",
      e_used: "پورت {p} قبلاً توسط {who} استفاده شده است.", e_restart: "عددی بین ۰ تا ۱۰۸۰۰ وارد کنید.", e_full: "همه‌ی جایگاه‌های این نقش پر است.",
      settings_addr: "آدرس پنل", addr_lbl: "دامنه یا آی‌پی",
      addr_hint: "دامنه‌ای را وارد کنید که رکورد A آن به این سرور اشاره می‌کند (پورت ۸۰ باید آزاد باشد تا گواهی معتبر به‌صورت خودکار صادر شود)، یا آی‌پی IPv4 سرور را وارد کنید (گواهی خودامضا و هشدار مرورگر). در آدرس جدید باید دوباره وارد شوید.",
      save_addr: "ذخیره‌ی آدرس", e_addr: "یک دامنه یا آی‌پی IPv4 معتبر وارد کنید.", addr_saved: "آدرس پنل ذخیره شد.", port_lbl: "پورت پنل", port_hint: "از هر پورتی به جز ۸۰ استفاده کنید. پس از تغییر، پورت را در فایروال باز کنید؛ پنل دوباره راه‌اندازی می‌شود و مرورگر به آدرس جدید هدایت می‌شود.", e_panel_port: "یک پورت بین ۱ و ۶۵۵۳۵ وارد کنید؛ پورت ۸۰ مجاز نیست.", c_addr_full: "پنل با آدرس {a}:{p} در دسترس خواهد بود.", nothing_changed: "تغییری وجود ندارد.", domain_wait: "در حال صدور گواهی. این کار ممکن است چند دقیقه طول بکشد…", domain_failed: "گواهی صادر نشد.", domain_timeout: "هنوز در انتظار هستیم. کمی بعد وضعیت را دوباره بررسی کنید.", port_restarting: "پنل روی پورت {p} دوباره راه‌اندازی می‌شود…", redirecting: "در حال هدایت به آدرس جدید…", disable_bbr: "غیرفعال کردن BBR", c_untune_t: "BBR غیرفعال شود؟", c_untune_b: "سرور به کنترل ازدحام استاندارد (cubic) برمی‌گردد. تنظیمات بافر حفظ می‌شود.",
      c_addr_t: "آدرس پنل تغییر کند؟", c_addr_b: "از این پس پنل با آدرس {a} در دسترس خواهد بود.",
      account: "حساب مدیر", username_lbl: "نام کاربری", cur_pw: "رمز فعلی",
      new_pw: "رمز جدید (برای حفظ رمز فعلی خالی بگذارید)", conf_pw: "تکرار رمز جدید", save_account: "ذخیره‌ی حساب",
      account_hint: "پس از ذخیره از حساب خارج می‌شوید.",
      e_user: "۳ تا ۳۲ حرف انگلیسی، عدد، نقطه، خط تیره یا زیرخط استفاده کنید.", e_cur: "رمز فعلی را وارد کنید.",
      e_newpw: "رمز جدید باید حداقل ۱۲ کاراکتر باشد.", e_same_pw: "رمز جدید باید با رمز فعلی متفاوت باشد.",
      e_match: "رمزهای وارد شده یکسان نیستند.", account_saved: "حساب به‌روز شد. با اطلاعات جدید وارد شوید.",
      c_acc_t: "حساب به‌روز شود؟", c_acc_b: "از حساب خارج می‌شوید و باید با اطلاعات جدید وارد شوید.",
      tuning: "بهینه‌سازی شبکه", bbr_yes: "کنترل ازدحام BBR روی این سرور در دسترس است.", bbr_no: "BBR روی این سرور فعال نیست. با اعمال تنظیمات، فعال‌سازی انجام می‌شود.", tuning_running: "در حال اعمال تنظیمات شبکه…",
      bbr_on: "BBR فعال است", bbr_off: "BBR فعال نیست", apply_tuning: "فعال‌سازی BBR", tuning_done: "تنظیمات اعمال شد.",
      c_tune_t: "تنظیمات شبکه اعمال شود؟", c_tune_b: "BBR فعال می‌شود. اگر ماژول کرنل نصب نباشد، ابتدا بسته‌ی آن نصب می‌شود. این کار چند دقیقه طول می‌کشد.",
      reconn_title: "اتصال مجدد خودکار", reconn_lbl: "اتصال مجدد خودکار تونل‌های قطع‌شده (هر ۲۰ ثانیه بررسی می‌شود)",
      save_reconnect: "ذخیره", reconnect_saved: "تنظیم اتصال مجدد ذخیره شد.",
      about: "درباره", about_desc: "هخامنش تانل مدیر تونل معکوس برای سرور EU و سرور ایران است و با یک پنل وب امن مدیریت می‌شود.",
      version: "نسخه", channel: "کانال", contact: "تماس", join_channel: "عضویت در کانال",
      thanks: "از اینکه هخامنش تانل را انتخاب کردید سپاسگزاریم.",
      c_del_t: "{x} حذف شود؟", c_del_b: "تنظیمات ذخیره‌شده حذف و نشست در حال اجرا متوقف می‌شود.", delete_ok: "حذف",
      confirm: "تأیید", logs_t: "گزارش · {x}", loading: "در حال بارگذاری…", no_output: "هنوز خروجی‌ای نیست.", reload: "بارگذاری مجدد", done: "بستن",
      req_failed: "درخواست ناموفق بود.", search_ph: "جستجوی تونل…", no_results: "تونلی با این جستجو پیدا نشد.",
      motto: "قدرت • امنیت • اتصال", banner_quote: "راهی به آزادی\nاز دل تاریخ تا آینده",
      about_motto: "تجربه‌ای امروز\nبا اصالت ایران باستان",
      feat_security: "امنیت", feat_speed: "سرعت", feat_stability: "پایداری", feat_trust: "اعتماد",
      sub_dashboard: "وضعیت کلی سرورها و تونل‌ها در یک نگاه", sub_tunnels: "مدیریت تونل‌های بین سرور ایران و سرور خارجی",
      sub_settings: "آدرس پنل، حساب مدیر و بهینه‌سازی سرور", sub_about: "درباره‌ی هخامنش تانل",
      menu: "منو", sections: "بخش‌ها", language: "زبان", close: "بستن",
      c_secret_t: "رمز فعلی جایگزین شود؟", c_secret_b: "یک رمز جدید جایگزین رمز موجود در فیلد می‌شود. همین رمز باید روی سرور دیگر هم تنظیم شود.",
      col_peer: "سرور متصل", col_public: "پورت‌های عبوری", peer_connected: "سرور مقابل متصل است", peer_waiting: "در انتظار سرور مقابل",
      secret_set: "رمز تنظیم شده", secret_missing: "بدون رمز", public_none: "هنوز پورتی نیست", pool_conns: "{n} اتصال آماده",
      conflict_port: "پورت {p} الان توسط {who} عبور داده می‌شود؛ این تونل تا وقتی آن تونل متوقف نشود یا پورت سرویس عوض نشود نمی‌تواند آن را عبور دهد.",
      conflict_external: "پورت {p} روی این سرور دست سرویس دیگری است؛ این تونل نمی‌تواند آن را عبور دهد.",
      stat_peers: "سرورهای مقابل متصل", stat_conflicts: "تداخل پورت", health_t: "سلامت تونل‌ها",
      health_hint: "وضعیت هر تونل جدا از بقیه: سرور مقابل، پورت‌های عبوری و تداخل‌ها",
      multi_hint: "چند سرور خارجی به یک سرور ایران: برای هر سرور خارجی یک تونل جدا بسازید. هر تونل باید پورت Bridge و Sync خودش را داشته باشد (خودکار پیشنهاد می‌شود) و رمز دو طرفش یکی باشد. اگر دو سرور خارجی سرویسی روی یک پورت یکسان داشته باشند (مثلاً ۴۴۳)، روی سرور ایران فقط یک تونل می‌تواند آن پورت را عبور دهد؛ پنل تداخل را روی تونل دیگر نشان می‌دهد تا بی‌صدا خراب نشود.",
      empty_guide: "هنوز تونلی ساخته نشده است. روی سرور ایران یک تونل ایران بسازید و روی سرور خارجی یک تونل EU با همان پورت‌های Bridge و Sync و همان رمز. برای هر سرور خارجی اضافه، همین کار را با یک تونل جدید و پورت‌های Bridge و Sync تازه تکرار کنید.",
      restart_every: "راه‌اندازی مجدد هر {n} دقیقه", live_stale: "آفلاین", public_on_iran: "روی سرور ایران", pw_hint: "حداقل ۱۲ کاراکتر.", copy: "کپی", copied: "کپی شد.",
      nav_random: "تانل رندوم", sub_random: "دوازده مسیر اتصال، انتخاب خودکار بهترین مسیر و جابه‌جایی خودکار هنگام خرابی مسیر فعال",
      rnd_intro_t: "تانل رندوم چطور کار می‌کند؟",
      rnd_intro: "تانل رندوم به‌جای تکیه بر یک مسیر ثابت، هر دوازده مسیر اتصال را بین سرور ایران و سرور خارجی آزمایش می‌کند، سرعت و پایداری هرکدام را می‌سنجد و ترافیک را روی بهترین مسیر می‌فرستد. اگر مسیر فعال قطع شود یا کیفیتش افت کند، تونل خودش به مسیر سالم بعدی می‌رود؛ بدون اینکه لازم باشد تنظیمات را دستی عوض کنید.",
      rnd_new: "تونل رندوم جدید", rnd_edit: "ویرایش تونل رندوم",
      rnd_setup_hint: "اول روی سرور ایران بسازید، کد اتصال را کپی کنید و بعد روی سرور خارجی وارد کنید.",
      rnd_edit_hint: "تغییر رمز یا پورت پایه باید روی هر دو سرور به‌صورت یکسان اعمال شود.",
      rnd_name: "نام تونل", rnd_name_ph: "مثلاً آلمان ۱",
      rnd_name_hint: "نامی که در فهرست تونل‌ها و گزارش‌ها می‌بینید.", e_rnd_name: "نام تونل را وارد کنید (حداکثر ۴۸ نویسه).", e_secret_crypto: "تولید امن رمز در این مرورگر در دسترس نیست؛ خودتان رمزی با دست‌کم ۱۶ نویسه وارد کنید.",
      rnd_role_iran_opt: "سرور ایران (آزمایش مسیرها و شروع اتصال)",
      rnd_role_eu_opt: "سرور خارجی (شنونده روی دوازده مسیر)",
      rnd_peer: "آدرس سرور خارجی",
      rnd_peer_hint: "آی‌پی یا دامنه‌ی سرور خارجی؛ سرور ایران هر دوازده مسیر را به همین آدرس آزمایش می‌کند.",
      e_rnd_peer: "آی‌پی یا دامنه‌ی معتبر سرور خارجی را وارد کنید.",
      rnd_base: "پورت پایه",
      rnd_base_hint: "دوازده پورت پشت سر هم از پورت پایه استفاده می‌شود: TCP روی پایه، +۱، +۳، +۵، +۶، +۷، +۸، +۹ و +۱۱ و UDP روی +۲، +۴ و +۱۰. این دوازده پورت باید در فایروال سرور خارجی باز باشند.",
      e_rnd_base: "پورت پایه را طوری انتخاب کنید که هر دوازده پورت (پایه تا پایه+۱۱) بین ۱ تا ۶۵۵۳۵ باشند.",
      e_rnd_base80: "یکی از دوازده پورت این بازه، پورت ۸۰ است که برای صدور و تمدید گواهی رزرو شده است. پورت پایه‌ی دیگری انتخاب کنید.",
      rnd_secret_hint: "رمز یکسان روی هر دو سرور؛ هر دوازده مسیر با همین رمز احراز هویت می‌شوند. با چسباندن کد اتصال روی سرور خارجی، رمز خودکار پر می‌شود.",
      e_rnd_secret: "رمز باید بین ۱۶ تا ۱۲۸ کاراکتر باشد.",
      rnd_auto_sync: "پورت‌های عبوری به‌صورت خودکار از سرور خارجی گرفته شوند",
      rnd_manual_ports: "پورت‌های عبوری دستی (با کاما جدا کنید)",
      rnd_manual_hint: "پورت‌های سرویسی که روی سرور ایران باز می‌شوند و به سرور خارجی می‌رسند؛ مثلاً 443, 2083.",
      e_rnd_manual: "حداقل یک پورت عبوری معتبر وارد کنید، یا همگام‌سازی خودکار را روشن کنید.",
      e_rnd_manual_conflict: "پورت {p} داخل بازه‌ی دوازده پورت تانل رندوم است و نمی‌تواند پورت عبوری باشد.",
      rnd_pairing_lbl: "کد اتصال سرور ایران",
      rnd_pairing_hint: "کدی را که هنگام ساخت تونل روی سرور ایران گرفتید اینجا بچسبانید تا رمز و پورت پایه خودکار پر شوند.",
      rnd_pairing_ph: "کد اتصال را اینجا بچسبانید (HTR1.…)", rnd_pairing_apply: "خواندن کد",
      e_rnd_pairing: "این کد اتصال معتبر نیست. کد کامل را از پنل سرور ایران کپی کنید و دوباره بچسبانید.",
      rnd_pairing_filled: "رمز و پورت پایه از کد اتصال پر شدند. حالا ذخیره کنید و تونل را شروع کنید.",
      rnd_code_t: "کد اتصال این تونل",
      rnd_code_hint: "این کد را روی سرور خارجی، در بخش «تانل رندوم» و فیلد «کد اتصال سرور ایران» بچسبانید تا رمز و پورت پایه خودکار تنظیم شوند. کد را مثل رمز نگه دارید و در اختیار دیگران نگذارید.",
      rnd_copy_code: "کپی کد اتصال", rnd_copy_failed: "کپی نشد؛ کد را دستی انتخاب و کپی کنید.",
      rnd_list_t: "تونل‌های رندوم", rnd_list_hint: "وضعیت هر تونل و هر دوازده مسیرش؛ این صفحه خودش به‌روز می‌شود.",
      rnd_empty_t: "هنوز تونل رندومی ساخته نشده است",
      rnd_step1: "روی سرور ایران، در همین بخش یک تونل رندوم با نقش «سرور ایران» بسازید و آدرس سرور خارجی را وارد کنید.",
      rnd_step2: "پس از ذخیره، کد اتصال نمایش داده می‌شود؛ آن را کپی کنید.",
      rnd_step3: "روی سرور خارجی، در بخش «تانل رندوم» تونلی با نقش «سرور خارجی» بسازید و کد اتصال را بچسبانید تا رمز و پورت پایه خودکار پر شوند.",
      rnd_step4: "تونل را روی هر دو سرور شروع کنید؛ شروع از سمت ایران هر دوازده مسیر را آزمایش می‌کند و بهترین مسیر فعال می‌شود.",
      rnd_search_ph: "جستجوی تونل رندوم…", rnd_range: "TCP: {tcp} · UDP: {udp}",
      rnd_listens: "در انتظار اتصال سرور ایران روی دوازده مسیر",
      rnd_active_path: "مسیر فعال: {x}", rnd_no_active: "هنوز مسیر فعالی انتخاب نشده است",
      rnd_paths_t: "مسیرهای اتصال", rnd_ping: "تأخیر", rnd_score: "امتیاز",
      rnd_state_probing: "در حال آزمایش مسیرها", rnd_state_connected: "متصل",
      rnd_state_failover: "در حال جابه‌جایی به مسیر سالم", rnd_state_backoff: "در انتظار تلاش دوباره",
      rnd_state_listening: "شنونده و آماده‌ی اتصال",
      rnd_path_testing: "در حال تست", rnd_path_up: "متصل", rnd_path_down: "قطع",
      rnd_path_active: "مسیر فعال", rnd_path_standby: "آماده", rnd_path_unknown: "نامشخص",
      rnd_desc_tcp_mux: "چند اتصال روی یک مسیر TCP",
      rnd_desc_h2: "شبیه ترافیک وب HTTP/2؛ وقتی مسیرهای خام بسته یا محدود شده‌اند",
      rnd_desc_wss: "وب‌سوکت امن روی TLS",
      rnd_desc_grpc: "قالب gRPC روی HTTP/2؛ برای شبکه‌هایی که فقط سرویس‌های وب را عبور می‌دهند",
      rnd_desc_quic: "مسیر سریع مبتنی بر QUIC",
      rnd_desc_trojan: "شبیه HTTPS معمولی؛ برای شبکه‌هایی که ترافیک وب را عبور می‌دهند",
      rnd_desc_noise: "رمزنگاری Noise روی TCP",
      rnd_desc_ssh: "کانال SSH؛ وقتی در شبکه فقط SSH مجاز است",
      rnd_desc_rudp: "UDP قابل اعتماد",
      rnd_desc_shadowsocks: "رمزنگاری سبک AEAD؛ وقتی TLS روی مسیر مشکل دارد",
      rnd_desc_noise_udp: "رمزنگاری Noise روی UDP؛ وقتی TCP دچار افت و قطعی می‌شود",
      rnd_desc_tcp: "اتصال مستقیم TCP",
      rnd_dash_sub: "{n} از {m} تونل رندوم فعال است", rnd_last_error: "آخرین خطا"
    }
  };

  // Language: a saved choice wins; otherwise follow the browser language.
  // Typing never changes the language.
  function initialLang() {
    try {
      var saved = localStorage.getItem("ht_lang");
      if (saved === "fa" || saved === "en") return saved;
    } catch (e) { /* storage unavailable */ }
    return /^fa/i.test(navigator.language || "") ? "fa" : "en";
  }
  var lang = initialLang();

  function t(key, vars) {
    var s = (STR[lang] && STR[lang][key]) || STR.en[key] || key;
    if (vars) Object.keys(vars).forEach(function (k) { s = s.split("{" + k + "}").join(String(vars[k])); });
    return s;
  }

  /* ============================================================
     HELPERS
     ============================================================ */
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var fld = function (f, n) { return f.elements.namedItem(n); };
  var pad = function (n) { return (n < 10 ? "0" : "") + n; };
  var fmtTime = function (d) { return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()); };
  var faNum = function (v) { return lang === "fa" ? String(v).replace(/\d/g, function (d) { return "۰۱۲۳۴۵۶۷۸۹"[d]; }) : String(v); };
  var clamp = function (n) { n = Number(n); return isFinite(n) ? Math.max(0, Math.min(100, n)) : 0; };

  function el(tag, attrs) {
    var n = document.createElement(tag);
    var kids = Array.prototype.slice.call(arguments, 2);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === undefined || v === null || v === false) return;
      if (k === "class") n.className = v;
      else if (k.indexOf("on") === 0 && typeof v === "function") n.addEventListener(k.slice(2), v);
      else if (v === true) n.setAttribute(k, "");
      else n.setAttribute(k, String(v));
    });
    kids.flat().forEach(function (kid) {
      if (kid === null || kid === undefined || kid === false) return;
      n.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    });
    return n;
  }

  function toast(msg, kind) {
    if (!msg) msg = kind === "error" ? t("req_failed") : t("saved");
    var box = $("#toasts");
    while (box.childNodes.length >= 3) box.firstChild.remove();
    var node = el("div", { class: "toast " + (kind || ""), role: kind === "error" ? "alert" : "status" }, msg,
      el("button", { type: "button", class: "toast-x", "aria-label": t("close"),
        onclick: function () { node.remove(); } }, "×"));
    box.appendChild(node);
    var ms = Math.min(9000, Math.max(3400, String(msg).length * 55));
    setTimeout(function () { node.classList.add("out"); }, ms);
    setTimeout(function () { node.remove(); }, ms + 400);
  }

  function parseId(id) {
    var m = String(id).match(/^(eu|iran)([1-9]|10)$/);
    return m ? { role: m[1], slot: Number(m[2]) } : null;
  }
  function roleName(r) { return r === "eu" ? t("role_eu") : t("role_iran"); }
  function labelOf(id) { var p = parseId(id); return p ? roleName(p.role) + " " + p.slot : id; }
  function findProfile(id) {
    for (var i = 0; i < state.profiles.length; i++) if (state.profiles[i].id === id) return state.profiles[i];
    return null;
  }
  function sortedProfiles() {
    return state.profiles.slice().sort(function (a, b) {
      if (a.role !== b.role) return a.role < b.role ? -1 : 1;
      return a.slot - b.slot;
    });
  }
  function freeSlots(role) {
    var out = [];
    for (var i = 1; i <= CFG.MAX_SLOTS; i++) if (!findProfile(role + i)) out.push(i);
    return out;
  }
  function runningCount() { return state.profiles.filter(function (p) { return p.running; }).length; }
  function peerOf(id) {
    var list = state.servers || [];
    for (var i = 0; i < list.length; i++) if (list[i].tunnel_id === id) return list[i];
    return null;
  }
  function conflictText(cf) {
    return cf.owner ? t("conflict_port", { p: cf.port, who: labelOf(cf.owner) })
      : t("conflict_external", { p: cf.port });
  }
  function conflictCount() {
    return state.profiles.reduce(function (n, p) {
      return n + ((p.runtime && p.runtime.conflicts) ? p.runtime.conflicts.length : 0);
    }, 0);
  }
  // Persian/Arabic digits typed in numeric fields are normalised to ASCII.
  function normDigits(v) {
    return String(v == null ? "" : v).replace(/[\u06F0-\u06F9\u0660-\u0669]/g, function (d) {
      var c = d.charCodeAt(0);
      return String(c >= 0x06F0 ? c - 0x06F0 : c - 0x0660);
    });
  }
  function usedPorts(exceptId) {
    var map = {};
    if (state.meta && state.meta.panel_port) map[state.meta.panel_port] = t("settings_addr");
    state.profiles.forEach(function (p) {
      if (p.id === exceptId) return;
      var c = p.config || {};
      var lbl = labelOf(p.id);
      if (c.bridge != null) map[c.bridge] = lbl;
      if (c.sync != null) map[c.sync] = lbl;
      (c.ports || []).forEach(function (n) { map[n] = lbl; });
    });
    (state.random || []).forEach(function (rt) {
      if (rt.id === exceptId || rt.base_port == null) return;
      for (var i = 0; i < 12; i++) map[rt.base_port + i] = rt.name || t("nav_random");
      (rt.manual_ports || []).forEach(function (n) { map[n] = rt.name || t("nav_random"); });
    });
    return map;
  }
  function fmtGB(x) { return x && x.total ? Number(x.used || 0).toFixed(1) + " / " + Number(x.total).toFixed(1) + " GB" : "—"; }
  // Shows the panel version with exactly one leading "v", whatever the stored form.
  function fmtVersion(v) {
    var s = String(v || "").replace(/^v+/i, "").trim();
    return s ? "v" + s : "—";
  }
  function ratioPct(x) { return x && x.total ? (Number(x.used || 0) / Number(x.total)) * 100 : 0; }
  function pctText(n) { return typeof n === "number" && isFinite(n) ? Math.round(n) + "%" : "—"; }

  /* ============================================================
     STATE & API
     ============================================================ */
  var state = { meta: {}, profiles: [], random: [], servers: [], healthcheck: { enabled: false, interval: 1 }, bbr: {}, checkedAt: null, statusError: "" };
  var session = { authed: false };
  var busy = {};
  var editId = null;
  var rndEditId = null;
  var rndPairing = null; // {name, code} shown after a random tunnel is saved
  var searchQuery = "";
  var logsId = null;
  var logsPath = null;
  var logsReq = 0;
  var jobGen = 0;        // bumped on sign-out: cancels background pollers
  var addrBusy = false;  // panel address / certificate job in flight
  var tuningBusy = false;
  var lastActivity = Date.now();

  function api(method, path, body) {
    var opts = { method: method, headers: { Accept: "application/json" }, credentials: "same-origin" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    if (window.AbortController) {
      var ctl = new AbortController();
      opts.signal = ctl.signal;
      setTimeout(function () { ctl.abort(); }, 20000);
    }
    return fetch("/api" + path, opts).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (res.status === 401 && path !== "/login" && path !== "/account") {
          onUnauthorized();
          throw new Error(t("expired"));
        }
        if (!res.ok) {
          var failure = new Error((data && data.error) || t("req_failed"));
          failure.status = res.status;
          throw failure;
        }
        return data;
      });
    }, function () {
      throw new Error(t("unreachable"));
    });
  }

  function onUnauthorized() {
    if (!session.authed) return;
    showLogin(t("expired"));
  }

  /* ============================================================
     SIGN-IN / SESSION
     ============================================================ */
  function showLogin(msg) {
    session.authed = false;
    jobGen++; // cancel waitForDomain / pollTuning / redirectWhenReady
    addrBusy = false;
    tuningBusy = false;
    $$("dialog").forEach(function (d) { if (d.open) d.close(); });
    logsId = null;
    logsPath = null;
    logsReq++;
    editId = null;
    rndEditId = null;
    rndPairing = null;
    busy = {};
    $("#view").replaceChildren();
    state = { meta: {}, profiles: [], random: [], servers: [], healthcheck: { enabled: false, interval: 1 }, bbr: {}, checkedAt: null, statusError: "" };
    live.ema = null; live.cpu = []; live.mem = []; live.refs = null; live.prevCpu = null;
    lastSampleAt = "";
    peerSig = "";
    tuningMsg = ""; tuningKind = "";
    if (tuningNote) { tuningNote.textContent = ""; tuningNote.className = "muted"; }
    searchQuery = "";
    $("#searchBox").value = "";
    setConn("");
    $("#adminName").textContent = "admin";
    $("#verText").textContent = "v—";
    $("#toasts").replaceChildren();
    closeNav();
    $("#app").hidden = true;
    $("#login").hidden = false;
    $("#lgPass").value = "";
    $("#lgPass").type = "password";
    var eye = $("#eye");
    eye.setAttribute("aria-pressed", "false");
    eye.textContent = t("show");
    var lgBtn = $("#lgBtn");
    lgBtn.disabled = false;
    lgBtn.textContent = t("sign_in");
    $("#lgMsg").textContent = msg || "";
    var card = $("#lgCard");
    card.classList.remove("in");
    setTimeout(function () { card.classList.add("in"); }, 30);
    setTimeout(function () { if (!document.activeElement || document.activeElement === document.body) $("#lgUser").focus(); }, 500);
  }

  var bootProbeDone = false;
  function enterApp() {
    bootProbeDone = true;
    session.authed = true;
    lastActivity = Date.now();
    return api("GET", "/state").then(function (s) {
      applyState(s);
      $("#login").hidden = true;
      $("#app").hidden = false;
      renderView();
      refresh();
    }, function (err) {
      session.authed = false;
      showLogin(err.message === t("expired") ? err.message : t("state_failed"));
    });
  }

  function onLogin(e) {
    e.preventDefault();
    var user = $("#lgUser").value.trim();
    var pass = $("#lgPass").value;
    $("#lgMsg").textContent = "";
    if (!user) { $("#lgMsg").textContent = t("enter_user"); return; }
    if (!pass) { $("#lgMsg").textContent = t("enter_pass"); return; }
    var btn = $("#lgBtn");
    btn.disabled = true;
    btn.textContent = t("signing_in");
    api("POST", "/login", { username: user, password: pass }).then(function () {
      $("#lgPass").value = "";
      btn.disabled = false;
      btn.textContent = t("sign_in");
      enterApp();
    }, function (err) {
      btn.disabled = false;
      btn.textContent = t("sign_in");
      $("#lgPass").value = "";
      $("#lgMsg").textContent = err.status === 401 ? t("bad_login") : err.status === 429 ? t("too_many") : err.message;
      $("#lgPass").focus();
    });
  }

  function signOut(reason) {
    var done = function () { showLogin(reason || t("signed_out")); };
    if (!session.authed) return done();
    session.authed = false;
    api("POST", "/logout").then(done, done);
  }

  function checkIdle() {
    if (session.authed && Date.now() - lastActivity > CFG.IDLE_MS) signOut(t("idle_out"));
  }

  /* ============================================================
     DATA
     ============================================================ */
  var connState = "";
  function setConn(st) {
    connState = st;
    var ok = st === "live";
    var off = st === "offline";
    $("#conn").className = "pill " + (ok ? "up" : off ? "down" : "");
    $("#connDot").className = "dot " + (ok ? "up" : off ? "down" : "");
    $("#connText").textContent = ok ? t("online") : off ? t("offline") : "";
  }

  function applyState(s) {
    state.meta = s.meta || {};
    state.profiles = Array.isArray(s.profiles) ? s.profiles : [];
    state.random = Array.isArray(s.random) ? s.random : [];
    state.healthcheck = s.healthcheck || state.healthcheck;
    state.bbr = s.bbr || {};
    $("#verText").textContent = fmtVersion(state.meta.version);
    if (state.meta.username) $("#adminName").textContent = state.meta.username;
  }

  function refresh() {
    if (!session.authed) return Promise.resolve();
    return Promise.all([
      api("GET", "/state").then(applyState),
      api("GET", "/status").then(function (st) {
        state.servers = Array.isArray(st.servers) ? st.servers : [];
        state.checkedAt = st.checked_at ? new Date(st.checked_at) : new Date();
        state.statusError = "";
        recordSample(st.checked_at);
      }, function (err) {
        state.statusError = err.message;
      })
    ]).then(function () {
      if (!session.authed) return;
      setConn("live");
      maybeRender();
    }, function (err) {
      if (session.authed && err.message !== t("expired")) setConn("offline");
    });
  }

  // Auto re-renders must not destroy focus: skip while any interactive
  // element inside the view (field, button, link) has focus.
  function viewHasFocus() {
    var a = document.activeElement;
    return !!a && a !== document.body && $("#view").contains(a) &&
      /^(INPUT|SELECT|TEXTAREA|BUTTON|A)$/.test(a.tagName);
  }
  function dialogOpen() { return $$("dialog").some(function (d) { return d.open; }); }

  function maybeRender() {
    if (!session.authed || viewHasFocus() || dialogOpen()) return;
    var r = route();
    if (r === "dashboard") updateLive();
    else if (r === "tunnels") renderTunnelList();
    else if (r === "random") renderRandomList();
  }

  /* ============================================================
     ROUTING & NAVIGATION
     ============================================================ */
  var ROUTES = [
    { id: "dashboard", key: "nav_dashboard", icon: '<path d="M4 11l8-7 8 7v9a1 1 0 0 1-1 1h-5v-6h-4v6H5a1 1 0 0 1-1-1z"/>' },
    { id: "tunnels", key: "nav_tunnels", icon: '<path d="M4 17c4-8 12-8 16 0M4 17h4m8 0h4M12 9v4"/>' },
    { id: "random", key: "nav_random", icon: '<path d="M4 6h4l8 12h4m0 0-3-3m3 3-3 3M4 18h4l2.4-3.6M13.6 9.6 16 6h4m0 0-3-3m3 3-3 3"/>' },
    { id: "settings", key: "nav_settings", icon: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>' },
    { id: "about", key: "nav_about", icon: '<circle cx="12" cy="12" r="9"/><path d="M12 16v-4"/><path d="M12 8h.01"/>' }
  ];
  var VIEWS = { dashboard: viewDashboard, tunnels: viewTunnels, random: viewRandom, settings: viewSettings, about: viewAbout };

  function route() {
    var id = (location.hash || "").replace(/^#\/?/, "");
    return VIEWS[id] ? id : "dashboard";
  }
  function go(id) { location.hash = "#/" + id; }

  function buildNav() {
    var links = ROUTES.map(function (r) {
      var svg = el("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
      svg.innerHTML = r.icon;
      return el("a", { href: "#/" + r.id, "data-route": r.id }, svg, t(r.key));
    });
    $("#nav").replaceChildren.apply($("#nav"), links);
  }

  function applyLanguage(preserveForms) {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    document.title = lang === "fa" ? "هخامنش تانل" : "Hakhamaneh Tunnel";
    $$("[data-i18n]").forEach(function (n) { n.textContent = t(n.getAttribute("data-i18n")); });
    $$("[data-i18n-ph]").forEach(function (n) { n.setAttribute("placeholder", t(n.getAttribute("data-i18n-ph"))); });
    $$("[data-set-lang]").forEach(function (b) {
      var on = b.getAttribute("data-set-lang") === lang;
      b.setAttribute("aria-pressed", String(on));
    });
    var eye = $("#eye");
    eye.textContent = eye.getAttribute("aria-pressed") === "true" ? t("hide") : t("show");
    $("#logoutText").textContent = t("logout");
    $("#brandMotto").textContent = t("motto");
    tickClock();
    $("#menuBtn").setAttribute("aria-label", t("menu"));
    $("#nav").setAttribute("aria-label", t("sections"));
    $$(".lang").forEach(function (n) { n.setAttribute("aria-label", t("language")); });
    $$("[data-close]").forEach(function (n) {
      if (n.getAttribute("aria-label")) n.setAttribute("aria-label", t("close"));
    });
    $("#searchBox").setAttribute("aria-label", t("search_ph"));
    $("#cCancel").textContent = t("cancel");
    $("#lReload").textContent = t("reload");
    $("#lDone").textContent = t("done");
    buildNav();
    if (session.authed) { setConn(connState || "live"); renderView(preserveForms); }
  }

  function setLanguage(l) {
    lang = l === "fa" ? "fa" : "en";
    try { localStorage.setItem("ht_lang", lang); } catch (e) { /* storage unavailable */ }
    applyLanguage(true); // the ONLY render that preserves typed form values
  }

  // Captures typed form values ONLY for a language-change re-render, so
  // switching language does not wipe what the user is typing. Normal
  // renders (edit, cancel, submit, background refresh) never preserve:
  // they must show the target profile's values or fresh defaults.
  function captureForms() {
    var saved = {};
    $$("#view form").forEach(function (form, fi) {
      $$("input, select, textarea", form).forEach(function (input) {
        if (!input.name) return;
        if (input.type === "radio") {
          if (input.checked) saved[fi + ":" + input.name] = input.value;
        } else {
          saved[fi + ":" + input.name] = input.type === "checkbox" ? input.checked : input.value;
        }
      });
    });
    return saved;
  }
  function restoreForms(saved) {
    $$("#view form").forEach(function (form, fi) {
      $$("input, select, textarea", form).forEach(function (input) {
        var key = fi + ":" + input.name;
        if (!input.name || !(key in saved)) return;
        if (input.type === "radio") input.checked = saved[key] === input.value;
        else if (input.type === "checkbox") input.checked = !!saved[key];
        else input.value = saved[key];
      });
      // Re-derive role-dependent visibility from the restored values.
      var role = fld(form, "role");
      if (role && role.value) {
        $$("[data-role]", form).forEach(function (n) {
          n.hidden = n.getAttribute("data-role") !== role.value;
        });
        var portsField = form.querySelector("#portsField, #rndPortsField");
        var autoSync = fld(form, "auto_sync");
        if (portsField && autoSync) portsField.hidden = !!autoSync.checked;
      }
    });
  }

  function renderView(preserveForms) {
    if (!session.authed) return;
    var savedForms = preserveForms ? captureForms() : null;
    var r = route();
    var meta = ROUTES.filter(function (x) { return x.id === r; })[0];
    $("#pageTitle").textContent = t(meta ? meta.key : "nav_dashboard");
    $("#pageSub").textContent = t("sub_" + r);
    $("#searchBox").setAttribute("placeholder", t(r === "random" ? "rnd_search_ph" : "search_ph"));
    $("#searchBox").setAttribute("aria-label", t(r === "random" ? "rnd_search_ph" : "search_ph"));
    $$("#nav a").forEach(function (a) {
      if (a.getAttribute("data-route") === r) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    var node;
    try { node = VIEWS[r](); }
    catch (err) { node = el("div", { class: "card" }, el("p", { class: "muted" }, err.message)); }
    $("#view").replaceChildren(node);
    if (savedForms) restoreForms(savedForms);
    if (r === "tunnels") renderTunnelList();
    if (r === "random") renderRandomList();
    if (r === "dashboard") updateLive();
    closeNav();
  }

  function openNav() {
    document.body.classList.add("nav-open");
    $("#scrim").hidden = false;
    $("#menuBtn").setAttribute("aria-expanded", "true");
    var main = $(".main");
    if (main) main.inert = true;
    var first = $("#nav a");
    if (first) first.focus();
  }
  function closeNav() {
    var wasOpen = document.body.classList.contains("nav-open");
    document.body.classList.remove("nav-open");
    $("#scrim").hidden = true;
    $("#menuBtn").setAttribute("aria-expanded", "false");
    var main = $(".main");
    if (main) main.inert = false;
    if (wasOpen && $("#side").contains(document.activeElement)) $("#menuBtn").focus();
  }

  /* ============================================================
     UI BUILDERS
     ============================================================ */
  function card(title, body, sub, actions) {
    return el("section", { class: "card" },
      el("div", { class: "card-h" },
        el("div", null, el("h2", null, title), sub ? el("p", { class: "muted" }, sub) : null),
        actions ? el("div", { class: "row" }, actions) : null),
      body);
  }
  function stat(label, value, tone) {
    return el("article", { class: "stat " + (tone || "") }, el("span", null, label), el("strong", null, String(value)));
  }
  function badge(text, tone) { return el("span", { class: "badge " + (tone || "") }, text); }
  function btn(label, o) {
    o = o || {};
    return el("button", {
      type: "button",
      class: "btn " + (o.kind || "plain") + (o.small ? " sm" : "") + (o.block ? " block" : ""),
      disabled: !!o.disabled, onclick: o.onclick || null
    }, label);
  }
  function meter(label, pct, detail) {
    var p = clamp(pct);
    var fill = el("i");
    fill.style.width = p + "%";
    return el("div", { class: "meter" },
      el("div", { class: "meter-t" }, el("span", null, label), el("span", null, detail)),
      el("div", { class: "bar", role: "progressbar", "aria-label": label, "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(Math.round(p)) }, fill));
  }
  function table(headers, rows) {
    return el("div", { class: "tbl-wrap" },
      el("table", { class: "tbl" },
        el("thead", null, el("tr", null, headers.map(function (h) { return el("th", { scope: "col" }, h); }))),
        el("tbody", null, rows)));
  }
  function emptyRow(cols, text) { return el("tr", null, el("td", { colspan: String(cols), class: "empty" }, text)); }
  function errBox(msg) { return el("div", { class: "note-box", role: "alert" }, msg); }
  function fieldErr(name) { return el("em", { class: "err", "data-err": name }); }

  /* ============================================================
     VIEW: DASHBOARD
     ============================================================ */
  /* ---------- live resources (dashboard) ---------- */
  var HIST = 90;                       // 90 samples x 2 s = 3 minutes
  var CHART_W = 600, CHART_H = 180;
  var RING_R = 42, RING_C = 2 * Math.PI * RING_R;
  var live = { refs: null, cpu: [], mem: [], tick: 0, busy: false, ema: null, prevCpu: null };
  var SMOOTH = 0.3; // exponential smoothing factor: lower = calmer graphs
  function ease(prev, next) { return prev == null ? next : prev + (next - prev) * SMOOTH; }

  function svgEl(tag, attrs) {
    var node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    return node;
  }
  function localServer() {
    var list = state.servers || [];
    for (var i = 0; i < list.length; i++) if (list[i].id === "panel") return list[i];
    return null;
  }
  function serverName(s) {
    if (s.id === "panel") return t("this_server");
    if (String(s.id).indexOf("peer-eu") === 0) return t("eu_server");
    if (String(s.id).indexOf("peer") === 0) return t("iran_server");
    return s.name || "Server";
  }
  function pushHist(arr, v) {
    arr.push(v);
    if (arr.length > HIST) arr.shift();
  }
  var lastSampleAt = "";
  function recordSample(checkedAt) {
    if (checkedAt && checkedAt === lastSampleAt) return;
    if (checkedAt) lastSampleAt = checkedAt;
    var local = localServer();
    if (!local) return;
    if (typeof local.cpu !== "number" && !local.ram && !local.disk) return;
    var e = live.ema || {};
    live.prevCpu = e.cpu == null ? null : e.cpu;
    e.cpu = typeof local.cpu === "number" ? ease(e.cpu, clamp(local.cpu)) : null;
    if (e.cpu == null) live.prevCpu = null;
    e.mem = local.ram && local.ram.total ? ease(e.mem, ratioPct(local.ram)) : null;
    e.disk = local.disk && local.disk.total ? ease(e.disk, ratioPct(local.disk)) : null;
    live.ema = e;
    pushHist(live.cpu, e.cpu == null ? (live.cpu[live.cpu.length - 1] || 0) : e.cpu);
    pushHist(live.mem, e.mem == null ? (live.mem[live.mem.length - 1] || 0) : e.mem);
  }
  function setRing(arc, pct) {
    arc.setAttribute("stroke-dashoffset", (RING_C * (1 - clamp(pct) / 100)).toFixed(2));
  }
  function yOf(v) { return CHART_H - (clamp(v) / 100) * (CHART_H - 10) - 5; }
  function pointsOf(arr) {
    var step = CHART_W / (HIST - 1), start = HIST - arr.length;
    return arr.map(function (v, i) { return ((start + i) * step).toFixed(1) + "," + yOf(v).toFixed(1); });
  }

  function gauge(title, cls) {
    var arc = svgEl("circle", { cx: 50, cy: 50, r: RING_R, class: "ring-arc " + cls,
      "stroke-dasharray": RING_C.toFixed(2), "stroke-dashoffset": RING_C.toFixed(2), transform: "rotate(-90 50 50)" });
    var svg = svgEl("svg", { viewBox: "0 0 100 100", class: "ring", "aria-hidden": "true" });
    svg.appendChild(svgEl("circle", { cx: 50, cy: 50, r: RING_R, class: "ring-track" }));
    svg.appendChild(arc);
    var val = el("span", { class: "ring-val mono" }, "—");
    var detail = el("span", { class: "gauge-detail mono" }, "—");
    var node = el("div", { class: "gauge" },
      el("div", { class: "ring-wrap" }, svg, val),
      el("span", { class: "gauge-label" }, title),
      detail);
    return { node: node, arc: arc, val: val, detail: detail };
  }

  function chart() {
    var svg = svgEl("svg", { viewBox: "0 0 " + CHART_W + " " + CHART_H, preserveAspectRatio: "none", class: "chart",
      role: "img", "aria-label": t("chart_aria") });
    var defs = svgEl("defs");
    var grad = svgEl("linearGradient", { id: "htArea", x1: 0, y1: 0, x2: 0, y2: 1 });
    grad.appendChild(svgEl("stop", { offset: "0", "stop-color": "#e9cd85", "stop-opacity": "0.30" }));
    grad.appendChild(svgEl("stop", { offset: "1", "stop-color": "#e9cd85", "stop-opacity": "0" }));
    defs.appendChild(grad);
    svg.appendChild(defs);
    [25, 50, 75].forEach(function (v) {
      var y = yOf(v).toFixed(1);
      svg.appendChild(svgEl("line", { x1: 0, x2: CHART_W, y1: y, y2: y, class: "grid-line", "vector-effect": "non-scaling-stroke" }));
    });
    var area = svgEl("path", { class: "area" });
    var memLine = svgEl("polyline", { class: "line-mem", "vector-effect": "non-scaling-stroke" });
    var cpuLine = svgEl("polyline", { class: "line-cpu", "vector-effect": "non-scaling-stroke" });
    svg.appendChild(area);
    svg.appendChild(memLine);
    svg.appendChild(cpuLine);
    return { svg: svg, area: area, cpu: cpuLine, mem: memLine };
  }
  function drawChart(c) {
    var cpu = pointsOf(live.cpu), mem = pointsOf(live.mem);
    c.cpu.setAttribute("points", cpu.join(" "));
    c.mem.setAttribute("points", mem.join(" "));
    if (cpu.length > 1) {
      var x0 = cpu[0].split(",")[0], xn = cpu[cpu.length - 1].split(",")[0];
      c.area.setAttribute("d", "M" + x0 + "," + CHART_H + " L" + cpu.join(" ") + " L" + xn + "," + CHART_H + " Z");
    } else {
      c.area.setAttribute("d", "");
    }
  }

  function ringTone(arc, base, v, has) {
    arc.setAttribute("class", "ring-arc " + base + (!has ? "" : v > 90 ? " danger" : v > 75 ? " warn" : ""));
  }
  function liveCard() {
    var cpu = gauge(t("cpu"), "cpu");
    var mem = gauge(t("ram"), "mem");
    var disk = gauge(t("disk"), "disk");
    var c = chart();
    var updated = el("span", { class: "muted" }, t("waiting"));
    live.refs = { cpu: cpu, mem: mem, disk: disk, chart: c, updated: updated };
    return el("section", { class: "card live" },
      el("div", { class: "card-h" },
        el("div", null, el("h2", null, t("live_res")), el("p", { class: "muted" }, t("live_sub"))),
        el("span", { class: "live-badge", id: "liveBadge" }, el("i", { "aria-hidden": "true" }), el("span", { id: "liveBadgeText" }, t("live_badge")))),
      el("div", { class: "gauges" }, cpu.node, mem.node, disk.node),
      el("div", { class: "chart-wrap" }, c.svg),
      el("div", { class: "row between" },
        el("div", { class: "legend" },
          el("span", null, el("i", { class: "sw sw-cpu" }), t("cpu")),
          el("span", null, el("i", { class: "sw sw-mem" }), t("ram")),
          el("span", { class: "muted" }, t("legend_hint"))),
        updated));
  }

  function trendText() {
    var e = live.ema, p = live.prevCpu;
    if (!e || e.cpu == null || p == null) return t("trend_steady");
    var d = e.cpu - p;
    if (Math.abs(d) < 0.5) return t("trend_steady");
    return d > 0 ? t("trend_up") : t("trend_down");
  }

  function updateLive() {
    var r = live.refs;
    if (!r) return;
    var e = live.ema;
    var local = localServer();
    var hasCpu = !!(e && e.cpu != null);
    var hasMem = !!(e && e.mem != null);
    var cpuV = hasCpu ? clamp(e.cpu) : 0;
    var memV = hasMem ? clamp(e.mem) : 0;
    var disk = local && local.disk && local.disk.total ? local.disk : null;
    var diskV = disk && e && e.disk != null ? clamp(e.disk) : 0;

    ringTone(r.cpu.arc, "cpu", cpuV, hasCpu);
    setRing(r.cpu.arc, cpuV);
    r.cpu.val.textContent = hasCpu ? Math.round(cpuV) + "%" : "—";
    r.cpu.detail.textContent = hasCpu ? trendText() : t("waiting");

    ringTone(r.mem.arc, "mem", memV, hasMem);
    setRing(r.mem.arc, memV);
    r.mem.val.textContent = hasMem ? Math.round(memV) + "%" : "—";
    r.mem.detail.textContent = fmtGB(local && local.ram);

    ringTone(r.disk.arc, "disk", diskV, !!disk);
    setRing(r.disk.arc, diskV);
    r.disk.val.textContent = disk ? Math.round(diskV) + "%" : "—";
    r.disk.detail.textContent = fmtGB(disk);

    drawChart(r.chart);
    r.updated.textContent = state.checkedAt ? t("updated") + " " + fmtTime(state.checkedAt) : t("waiting");
    var badge = $("#liveBadge"), badgeText = $("#liveBadgeText");
    if (badge && badgeText) {
      var stale = !!state.statusError;
      badge.classList.toggle("stale", stale);
      badgeText.textContent = stale
        ? t("live_stale") + (state.checkedAt ? " · " + fmtTime(state.checkedAt) : "")
        : t("live_badge");
    }
    renderPeers();
  }

  var peerSig = "";
  function renderPeers() {
    var grid = $("#peerGrid");
    if (!grid) return;
    var peers = (state.servers || []).filter(function (s) { return s.id !== "panel"; });
    var sig = lang + "|" + JSON.stringify(peers);
    if (sig === peerSig && grid.childNodes.length) return; // unchanged: keep DOM (and focus)
    peerSig = sig;
    var nodes = peers.length ? peers.map(serverCard) : [el("section", { class: "card" }, el("p", { class: "muted" }, t("no_peers")))];
    grid.replaceChildren.apply(grid, nodes);
  }

  // Runs every 2 seconds: status and the live panel. Every 10 seconds: full state too.
  function liveTick() {
    if (!session.authed || document.hidden || dialogOpen() || live.busy) return;
    live.busy = true;
    live.tick++;
    var withState = live.tick % 5 === 0 || route() === "random";
    var status = api("GET", "/status").then(function (st) {
      state.servers = Array.isArray(st.servers) ? st.servers : [];
      state.checkedAt = st.checked_at ? new Date(st.checked_at) : new Date();
      state.statusError = "";
      recordSample(st.checked_at);
      setConn("live");
    }, function (err) {
      state.statusError = err.message;
      if (session.authed && err.message !== t("expired")) setConn("offline");
    });
    var step = withState
      ? status.then(function () { return api("GET", "/state").then(applyState); })
      : status;
    step.then(function () {
      live.busy = false;
      if (!session.authed) return;
      var r = route();
      if (r === "dashboard") {
        if (withState && !viewHasFocus() && !dialogOpen()) renderView();
        else updateLive();
      } else if (r === "tunnels" && withState && !viewHasFocus() && !dialogOpen()) {
        renderTunnelList();
      } else if (r === "random" && withState && !dialogOpen()) {
        // List-only re-render: the form above it is never rebuilt, so
        // typing is safe. Skip only while focus sits inside the list
        // itself, where replacing nodes would drop it.
        var list = $("#rndList");
        if (!(list && list.contains(document.activeElement))) renderRandomList();
      }
    }, function () { live.busy = false; });
  }

  function viewDashboard() {
    var servers = state.servers || [];
    var online = servers.filter(function (s) { return s.up; }).length;
    var lats = servers.filter(function (s) { return s.up && typeof s.latency_ms === "number"; })
      .map(function (s) { return s.latency_ms; });
    var avg = lats.length ? Math.round(lats.reduce(function (a, b) { return a + b; }, 0) / lats.length) + " ms" : "—";
    var total = state.profiles.length;
    var running = runningCount();

    var peersUp = state.profiles.filter(function (p) {
      var peer = peerOf(p.id);
      return p.running && ((p.runtime && p.runtime.peer_connected) || (peer && peer.up));
    }).length;
    var conflicts = conflictCount();
    var stats = el("div", { class: "stats" },
      stat(t("stat_running"), total ? running + " / " + total : "—", total && running === total ? "ok" : (running ? "info" : "")),
      stat(t("stat_peers"), total ? peersUp + " / " + total : "—", total && peersUp === total ? "ok" : (peersUp ? "info" : "")),
      stat(t("stat_latency"), avg, "info"),
      stat(t("stat_conflicts"), total ? conflicts : "—", conflicts ? "bad" : total ? "ok" : ""));

    var head = el("div", { class: "row between" },
      el("p", { class: "muted" }, state.checkedAt ? t("last_checked") + ": " + fmtTime(state.checkedAt) : t("never")),
      btn(t("check_now"), { kind: "primary", onclick: function () { refresh().then(function () { renderView(); }); } }));

    var rows = sortedProfiles().map(function (p) { return tunnelRow(p, true); });
    if (!rows.length) rows = [emptyRow(7, t("empty_guide"))];

    return el("div", { class: "page" },
      head,
      state.statusError ? errBox(state.statusError) : null,
      stats,
      liveCard(),
      el("div", { class: "servers", id: "peerGrid" }),
      card(t("health_t"), table([t("col_tunnel"), t("col_role"), t("col_peer"), t("col_ports"), t("col_public"), t("col_status"), t("col_actions")], rows), t("health_hint")),
      randomSummaryCard());
  }

  function serverCard(s) {
    var up = !!s.up;
    var body;
    if (!up) body = el("p", { class: "muted" }, t("not_answering"));
    else if (s.cpu == null && !s.ram && !s.disk) body = el("p", { class: "muted" }, t("no_metrics"));
    else body = [
      meter(t("cpu"), s.cpu, pctText(s.cpu)),
      meter(t("ram"), ratioPct(s.ram), fmtGB(s.ram)),
      meter(t("disk"), ratioPct(s.disk), fmtGB(s.disk))
    ];
    return el("article", { class: "card" },
      el("div", { class: "card-h" },
        el("div", null, el("h2", null, serverName(s) + (s.tunnel_id ? " · " + labelOf(s.tunnel_id) : "")), el("p", { class: "mono muted" }, s.address || "—")),
        el("span", { class: "pill " + (up ? "up" : "down") }, el("i", { class: "dot " + (up ? "up" : "down") }), up ? t("online") : t("offline"))),
      el("div", { class: "kv" }, el("span", null, t("latency")),
        el("strong", { class: "mono" }, up && typeof s.latency_ms === "number" ? s.latency_ms + " ms" : "—")),
      body);
  }

  function tunnelRow(p, compact) {
    var c = p.config || {};
    var id = p.id;
    var isBusy = !!busy[id];
    var rt = p.runtime || null;
    var peer = peerOf(id);

    var peerCell;
    if (p.role === "eu") {
      peerCell = el("div", null,
        el("div", { class: "mono" }, c.iran_ip || "—"),
        el("div", { class: "muted sm" }, p.running && peer && peer.up
          ? t("peer_connected") + (typeof peer.latency_ms === "number" ? " · " + peer.latency_ms + " ms" : "")
          : p.running ? t("peer_waiting") : t("stopped")));
    } else if (rt && rt.peer_connected) {
      peerCell = el("div", null,
        el("div", null, peer && peer.address ? el("span", { class: "mono" }, peer.address) : t("peer_connected")),
        el("div", { class: "muted sm" }, t("pool_conns", { n: rt.pool_conns || 0 }) +
          (peer && typeof peer.latency_ms === "number" ? " · " + peer.latency_ms + " ms" : "")));
    } else {
      peerCell = el("span", { class: "muted" }, p.running ? t("peer_waiting") : "—");
    }

    var publicCell;
    if (p.role === "eu") publicCell = el("span", { class: "muted sm" }, t("public_on_iran"));
    else if (rt && rt.public_ports && rt.public_ports.length) {
      publicCell = el("span", { class: "mono" }, rt.public_ports.join(", "));
    } else if (!c.auto_sync && c.ports && c.ports.length) {
      publicCell = el("span", { class: "mono" }, c.ports.join(", "));
    } else publicCell = el("span", { class: "muted" }, t("public_none"));

    var statusBits = [p.error ? badge(t("corrupt"), "bad")
      : badge(p.running ? t("running") : t("stopped"), p.running ? "ok" : "")];
    if (!compact) {
      statusBits.push(badge(c.secret ? t("secret_set") : t("secret_missing"), c.secret ? "info" : "warn"));
      if (c.restart_minutes > 0) statusBits.push(badge(t("restart_every", { n: c.restart_minutes }), ""));
    }
    if (rt && rt.conflicts) {
      rt.conflicts.forEach(function (cf) {
        statusBits.push(el("div", { class: "conflict-note" }, conflictText(cf)));
      });
    }

    var acts = [
      btn(p.running ? t("stop") : t("start"), { kind: p.running ? "plain" : "primary", small: true, disabled: isBusy,
        onclick: function () { runAction(id, p.running ? "stop" : "start"); } }),
      btn(t("logs"), { small: true, onclick: function () { openLogs(id); } })
    ];
    if (!compact) {
      acts.push(btn(t("restart"), { small: true, disabled: isBusy || !p.running, onclick: function () { runAction(id, "restart"); } }));
      acts.push(btn(t("edit"), { small: true, disabled: isBusy, onclick: function () { editTunnel(id); } }));
      acts.push(btn(t("delete"), { kind: "danger", small: true, disabled: isBusy, onclick: function () { runAction(id, "delete"); } }));
    }
    var cells = [
      el("td", { class: "mono" }, labelOf(id)),
      el("td", null, badge(roleName(p.role), p.role === "eu" ? "info" : "warn")),
      el("td", null, peerCell),
      el("td", { class: "mono" }, (c.bridge != null ? c.bridge : "—") + " / " + (c.sync != null ? c.sync : "—")),
      el("td", null, publicCell),
      el("td", null, el("div", { class: "status-stack" }, statusBits)),
      el("td", null, el("div", { class: "acts" }, acts))
    ];
    return el("tr", { class: isBusy ? "busy" : null }, cells);
  }

  function runAction(id, action) {
    if (busy[id]) return;
    var run = function () {
      busy[id] = true;
      renderCurrent();
      var ok = false;
      var req = action === "delete" ? api("DELETE", "/profiles/" + id) : api("POST", "/profiles/" + id + "/" + action);
      req.then(function () {
        ok = true;
        toast(labelOf(id) + " · " + t("done_" + (action === "delete" ? "delete" : action)), "ok");
      }, function (err) {
        toast(err.message, "error");
      }).then(function () {
        delete busy[id];
        return refresh();
      }).then(function () {
        // Deleted the tunnel open in the edit form: full render so the
        // stale form cannot recreate it on save.
        if (ok && action === "delete" && editId === id) {
          editId = null;
          if (route() === "tunnels") { renderView(); return; }
        }
        renderCurrent();
      });
    };
    if (action === "delete") {
      confirmDlg(t("c_del_t", { x: labelOf(id) }), t("c_del_b"), t("delete_ok"), "danger").then(function (ok) { if (ok) run(); });
    } else {
      run();
    }
  }

  function renderCurrent() {
    var r = route();
    if (r === "tunnels") renderTunnelList();
    else if (r === "random") renderRandomList();
    else if (r === "dashboard") renderView();
  }

  /* ============================================================
     VIEW: TUNNELS (setup form + list)
     ============================================================ */
  function defaultPortPair() {
    var used = usedPorts(null);
    for (var b = 7000; b < 65000; b += 2) {
      if (!used[b] && !used[b + 1]) return [b, b + 1];
    }
    return [7000, 7001];
  }

  function viewTunnels() {
    var prof = editId ? findProfile(editId) : null;
    if (editId && !prof) editId = null;
    var isEdit = !!prof;
    var c = prof ? (prof.config || {}) : {};
    var role = prof ? prof.role : "eu";
    var pair = isEdit ? [c.bridge, c.sync] : defaultPortPair();

    var form = el("form", { id: "setupForm", class: "stack", novalidate: true, onsubmit: onSetupSubmit, onchange: onSetupChange, oninput: onSetupInput },
      el("p", { class: "guide-box" }, t("multi_hint")),
      el("div", { class: "field" },
        el("span", { class: "chk" }, t("server_role")),
        el("div", { class: "seg", role: "radiogroup", "aria-label": t("server_role") },
          el("label", { class: "opt" }, el("input", { type: "radio", name: "role", value: "eu", checked: role === "eu", disabled: isEdit }), el("span", null, t("role_eu_opt"))),
          el("label", { class: "opt" }, el("input", { type: "radio", name: "role", value: "iran", checked: role === "iran", disabled: isEdit }), el("span", null, t("role_iran_opt"))))),
      el("label", { class: "field", "data-role": "eu", hidden: role !== "eu" },
        el("span", null, t("iran_ip")),
        el("input", { name: "iran_ip", dir: "ltr", inputmode: "decimal", autocomplete: "off", spellcheck: "false", placeholder: "203.0.113.10", value: c.iran_ip || "" }),
        fieldErr("iran_ip")),
      el("div", { class: "grid-fields" },
        el("label", { class: "field" }, el("span", null, t("bridge")),
          el("input", { name: "bridge", dir: "ltr", inputmode: "numeric", autocomplete: "off", placeholder: "7000", value: pair[0] != null ? String(pair[0]) : "" }),
          fieldErr("bridge")),
        el("label", { class: "field" }, el("span", null, t("sync")),
          el("input", { name: "sync", dir: "ltr", inputmode: "numeric", autocomplete: "off", placeholder: "7001", value: pair[1] != null ? String(pair[1]) : "" }),
          fieldErr("sync"))),
      el("div", { class: "stack", "data-role": "iran", hidden: role !== "iran" },
        el("label", { class: "chk" },
          el("input", { type: "checkbox", name: "auto_sync", checked: role === "iran" ? (c.auto_sync !== false) : false }),
          el("span", null, t("auto_sync"))),
        el("label", { class: "field", id: "portsField", hidden: role === "iran" && c.auto_sync !== false },
          el("span", null, t("ports_lbl")),
          el("input", { name: "ports", dir: "ltr", autocomplete: "off", spellcheck: "false", placeholder: "80, 443, 2083",
            value: Array.isArray(c.ports) ? c.ports.join(", ") : "" }),
          fieldErr("ports"))),
      el("label", { class: "field" },
        el("span", null, t("secret_lbl")),
        el("div", { class: "row" },
          el("input", { name: "secret", type: "password", dir: "ltr", autocomplete: "off", spellcheck: "false", placeholder: t("secret_ph"), value: c.secret || "" }),
          btn(t("show"), { small: true, onclick: function (e) {
            var input = fld(e.currentTarget.closest("form"), "secret");
            var show = input.type === "password";
            input.type = show ? "text" : "password";
            e.currentTarget.textContent = show ? t("hide") : t("show");
          } }),
          btn(t("generate"), { small: true, onclick: function (e) {
            var input = fld(e.currentTarget.closest("form"), "secret");
            var fill = function () {
              var bytes = new Uint8Array(24);
              if (!(window.crypto || {}).getRandomValues) { toast(t("e_secret_crypto"), "error"); return; } crypto.getRandomValues(bytes);
              input.value = Array.prototype.map.call(bytes, function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
              input.focus(); input.select();
            };
            if (!input.value.trim()) { fill(); return; }
            confirmDlg(t("c_secret_t"), t("c_secret_b"), t("generate"), "primary")
              .then(function (ok) { if (ok) fill(); });
          } })),
        el("span", { class: "hint" }, t("secret_hint")),
        fieldErr("secret")),
      el("label", { class: "field" },
        el("span", null, t("restart_lbl")),
        el("input", { name: "restart", dir: "ltr", inputmode: "numeric", autocomplete: "off", placeholder: "0", value: String(c.restart_minutes || 0) }),
        el("span", { class: "hint" }, t("restart_hint")),
        fieldErr("restart")),
      el("div", { class: "row end" },
        isEdit ? btn(t("cancel"), { onclick: function () { editId = null; renderView(); } }) : null,
        el("button", { type: "submit", class: "btn primary", id: "setupSave" }, isEdit ? t("save") : t("save_start"))));

    return el("div", { class: "page" },
      card(isEdit ? t("edit_tunnel") + " · " + labelOf(prof.id) : t("new_tunnel"), form, isEdit ? t("setup_edit_hint") : t("setup_hint")),
      card(t("tunnels"), el("div", { id: "tunnelList" }), t("tunnels_hint")),
      el("div", { class: "banner", "aria-hidden": "true" },
        el("img", { src: "/bg.webp", alt: "" }),
        el("div", { class: "veil" }),
        el("div", { class: "quote" }, t("banner_quote").split("\n").map(function (line, i) {
          return i ? [el("br"), line] : line;
        }))));
  }

  function profileMatches(p) {
    if (!searchQuery) return true;
    var c = p.config || {};
    var rt = p.runtime || {};
    var hay = [labelOf(p.id), p.id, roleName(p.role), c.iran_ip || "", c.bridge, c.sync,
      p.role === "eu" ? "eu europe خارجی اروپا" : "iran ایران",
      p.running ? "running فعال" : "stopped متوقف",
      (c.ports || []).join(" "), (rt.public_ports || []).join(" "),
      (rt.conflicts || []).map(function (cf) { return cf.port; }).join(" ")].join(" ").toLowerCase();
    return hay.indexOf(searchQuery) !== -1;
  }

  function renderTunnelList() {
    var wrap = $("#tunnelList");
    if (!wrap) return;
    var rows = sortedProfiles().filter(profileMatches).map(function (p) { return tunnelRow(p, false); });
    if (!rows.length) rows = [emptyRow(7, searchQuery ? t("no_results") : t("empty_guide"))];
    wrap.replaceChildren(table([t("col_tunnel"), t("col_role"), t("col_peer"), t("col_ports"), t("col_public"), t("col_status"), t("col_actions")], rows));
  }

  function editTunnel(id) {
    editId = id;
    if (route() === "tunnels") renderView();
    else go("tunnels");
  }

  function clearErrors(form) {
    $$("[data-err]", form).forEach(function (n) { n.textContent = ""; });
    $$("input", form).forEach(function (i) { i.removeAttribute("aria-invalid"); });
  }
  function showErrors(form, errors) {
    Object.keys(errors).forEach(function (k) {
      var n = form.querySelector('[data-err="' + k + '"]');
      if (n) n.textContent = errors[k];
      var input = fld(form, k);
      if (input && input.setAttribute) input.setAttribute("aria-invalid", "true");
    });
    var first = Object.keys(errors)[0];
    if (first && fld(form, first) && fld(form, first).focus) fld(form, first).focus();
  }

  function onSetupChange(e) {
    var form = e.currentTarget;
    if (e.target.name === "role") {
      var role = e.target.value;
      $$("[data-role]", form).forEach(function (n) { n.hidden = n.getAttribute("data-role") !== role; });
      if (role === "iran" && !editId) {
        fld(form, "auto_sync").checked = true;
        $("#portsField").hidden = true;
      }
    }
    if (e.target.name === "auto_sync") $("#portsField").hidden = !!e.target.checked;
  }

  // Live feedback while typing bridge/sync/manual ports: a port another
  // tunnel already uses is flagged at once, not only after saving.
  function onSetupInput(e) {
    var form = e.currentTarget;
    var name = e.target.name;
    if (name !== "bridge" && name !== "sync" && name !== "ports") return;
    var used = usedPorts(editId);
    var check = function (field) {
      var input = fld(form, field);
      var err = form.querySelector('[data-err="' + field + '"]');
      if (!input || !err) return;
      var raw = normDigits(input.value.trim());
      if (!raw) { err.textContent = ""; return; }
      var parts = field === "ports" ? raw.split(/[,،\s]+/).filter(Boolean) : [raw];
      var msg = "";
      for (var i = 0; i < parts.length; i++) {
        var n = parsePort(parts[i]);
        if (n === null) { msg = t("e_port"); break; }
        if (used[n]) { msg = t("e_used", { p: n, who: used[n] }); break; }
      }
      if (!msg && (field === "bridge" || field === "sync")) {
        var b = parsePort(normDigits(fld(form, "bridge").value.trim()));
        var sy = parsePort(normDigits(fld(form, "sync").value.trim()));
        if (b !== null && b === sy) msg = t("e_same");
      }
      err.textContent = msg;
    };
    check(name);
    if (name === "bridge" || name === "sync") check(name === "bridge" ? "sync" : "bridge");
  }

  function parsePort(raw) {
    if (!/^\d{1,5}$/.test(raw)) return null;
    var n = Number(raw);
    return n >= 1 && n <= 65535 ? n : null;
  }

  function validateTunnel(role, v, id) {
    var errors = {};
    var used = usedPorts(id);
    var payload = { role: role };

    var checkPort = function (raw, name) {
      var n = parsePort(raw);
      if (n === 80) { errors[name] = t("e_port80"); return null; }
      if (n === null) { errors[name] = t("e_port"); return null; }
      if (used[n]) { errors[name] = t("e_used", { p: n, who: used[n] }); return null; }
      return n;
    };

    if (role === "eu") {
      if (!IPV4.test(v.iran_ip)) errors.iran_ip = t("e_ip");
      else payload.iran_ip = v.iran_ip;
    }
    var b = checkPort(v.bridge, "bridge");
    var s = checkPort(v.sync, "sync");
    if (b !== null && s !== null && b === s) errors.sync = t("e_same");
    payload.bridge = b;
    payload.sync = s;

    if (role === "iran") {
      payload.auto_sync = !!v.auto_sync;
      payload.ports = [];
      if (v.auto_sync) {
        // Ports field is hidden: never validate it or block the save on
        // it. Keep any previously saved ports untouched.
        var existing = id ? findProfile(id) : null;
        if (existing && existing.config && Array.isArray(existing.config.ports)) {
          payload.ports = existing.config.ports.slice();
        }
      } else {
        var parts = v.ports.split(/[,،\s]+/).filter(Boolean);
        if (!parts.length) errors.ports = t("e_ports");
        else {
          var nums = [];
          for (var i = 0; i < parts.length && !errors.ports; i++) {
            var n = checkPort(parts[i], "ports");
            if (n === null) break;
            if (n === b || n === s) errors.ports = t("e_conflict", { p: n });
            else if (nums.indexOf(n) === -1) nums.push(n);
          }
          if (!errors.ports) payload.ports = nums.sort(function (x, y) { return x - y; });
        }
      }
    }

    var restartRaw = v.restart === "" ? "0" : v.restart; // empty means off
    if (!/^\d{1,5}$/.test(restartRaw) || Number(restartRaw) > CFG.MAX_RESTART) errors.restart = t("e_restart");
    else payload.restart_minutes = Number(restartRaw);

    if (!/^[A-Za-z0-9._~+/=:-]{16,128}$/.test(v.secret || "")) errors.secret = t("e_secret");
    else payload.secret = v.secret;

    return { errors: errors, payload: payload };
  }

  function onSetupSubmit(e) {
    e.preventDefault();
    var form = e.currentTarget;
    clearErrors(form);
    var role = fld(form, "role").value;
    var id = editId;
    var isNew = !id;
    if (isNew) {
      var free = freeSlots(role);
      if (!free.length) { toast(t("e_full"), "error"); return; }
      id = role + free[0];
    }
    var res = validateTunnel(role, {
      iran_ip: normDigits(fld(form, "iran_ip").value.trim()),
      bridge: normDigits(fld(form, "bridge").value.trim()),
      sync: normDigits(fld(form, "sync").value.trim()),
      auto_sync: fld(form, "auto_sync").checked,
      ports: normDigits(fld(form, "ports").value.trim()),
      restart: normDigits(fld(form, "restart").value.trim()),
      secret: fld(form, "secret").value.trim()
    }, id);
    if (Object.keys(res.errors).length) { showErrors(form, res.errors); return; }

    var save = $("#setupSave");
    save.disabled = true;
    busy[id] = true;
    var savedOk = false;
    api("PUT", "/profiles/" + id, res.payload).then(function () {
      savedOk = true;
      if (!isNew) { toast(labelOf(id) + " · " + t("saved"), "ok"); return; }
      return api("POST", "/profiles/" + id + "/start").then(function () {
        toast(labelOf(id) + " · " + t("saved_started"), "ok");
      }, function (err) {
        toast(labelOf(id) + " · " + t("saved_no_start") + err.message, "error");
      });
    }, function (err) {
      toast(err.message, "error");
    }).then(function () {
      delete busy[id];
      if (!savedOk) { save.disabled = false; return null; } // keep typed values + edit mode
      editId = null;
      return refresh();
    }).then(function () { if (savedOk) renderView(); });
  }

  /* ============================================================
     VIEW: RANDOM TUNNEL (twelve paths, best path wins, auto-failover)
     ============================================================ */
  // Preference order for display; offsets follow the base-port range:
  // TCP on base/+1/+3/+5/+6/+7/+8/+9/+11, UDP on +2/+4/+10.
  var RND_PATHS = [
    { name: "tcp-mux", label: "TCP-MUX", desc: "rnd_desc_tcp_mux", off: 0, proto: "TCP" },
    { name: "h2", label: "H2", desc: "rnd_desc_h2", off: 6, proto: "TCP" },
    { name: "wss", label: "WSS", desc: "rnd_desc_wss", off: 1, proto: "TCP" },
    { name: "grpc", label: "gRPC", desc: "rnd_desc_grpc", off: 7, proto: "TCP" },
    { name: "quic", label: "QUIC", desc: "rnd_desc_quic", off: 2, proto: "UDP" },
    { name: "trojan", label: "Trojan", desc: "rnd_desc_trojan", off: 8, proto: "TCP" },
    { name: "noise", label: "Noise", desc: "rnd_desc_noise", off: 3, proto: "TCP" },
    { name: "ssh", label: "SSH", desc: "rnd_desc_ssh", off: 11, proto: "TCP" },
    { name: "rudp", label: "RUDP", desc: "rnd_desc_rudp", off: 4, proto: "UDP" },
    { name: "shadowsocks", label: "Shadowsocks", desc: "rnd_desc_shadowsocks", off: 9, proto: "TCP" },
    { name: "noise-udp", label: "Noise-UDP", desc: "rnd_desc_noise_udp", off: 10, proto: "UDP" },
    { name: "tcp", label: "TCP", desc: "rnd_desc_tcp", off: 5, proto: "TCP" }
  ];
  function transportLabel(name) {
    for (var i = 0; i < RND_PATHS.length; i++) if (RND_PATHS[i].name === name) return RND_PATHS[i].label;
    return name || "—";
  }
  function findRandom(id) {
    var list = state.random || [];
    for (var i = 0; i < list.length; i++) if (String(list[i].id) === String(id)) return list[i];
    return null;
  }
  function rndStateBadge(rt) {
    var run = rt.runtime || null;
    if (rt.error) return badge(t("corrupt"), "bad");
    if (run && run.state && run.state !== "stopped") {
      var tone = run.state === "connected" ? "ok" : run.state === "listening" ? "info"
        : run.state === "backoff" ? "bad" : "warn";
      return badge(t("rnd_state_" + run.state), tone);
    }
    return badge(rt.running ? t("running") : t("stopped"), rt.running ? "ok" : "");
  }

  // Small dashboard summary; renders nothing when there are none.
  function randomSummaryCard() {
    var list = state.random || [];
    if (!list.length) return null;
    var running = list.filter(function (rt) { return rt.running; }).length;
    var rows = list.map(function (rt) {
      var run = rt.runtime || {};
      return el("div", { class: "kv" },
        el("span", null, (rt.name || t("nav_random")) + " · " + t(rt.role === "eu" ? "eu_server" : "iran_server")),
        el("span", { class: "row" }, rndStateBadge(rt),
          run.active ? badge(t("rnd_active_path", { x: transportLabel(run.active) }), "ok") : null));
    });
    return card(t("nav_random"), el("div", null, rows),
      t("rnd_dash_sub", { n: running, m: list.length }),
      btn(t("nav_random"), { kind: "primary", small: true, onclick: function () { go("random"); } }));
  }

  function copyText(text) {
    var done = function () { toast(t("copied"), "ok"); };
    var fallback = function () {
      var ta = el("textarea", { dir: "ltr" });
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      ta.remove();
      if (ok) done(); else toast(t("rnd_copy_failed"), "error");
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else fallback();
  }

  // Pairing code: "HTR1." + base64url(JSON {v:1,host,port,secret,name}).
  // Parsed defensively; anything unexpected returns null.
  function parsePairing(code) {
    try {
      var raw = String(code || "").trim();
      if (raw.length > 4096 || raw.indexOf("HTR1.") !== 0) return null;
      var b64 = raw.slice(5).replace(/-/g, "+").replace(/_/g, "/");
      while (b64.length % 4) b64 += "=";
      var bin = atob(b64);
      var json;
      if (window.TextDecoder) {
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        json = new TextDecoder("utf-8").decode(bytes);
      } else {
        json = decodeURIComponent(escape(bin));
      }
      var obj = JSON.parse(json);
      if (!obj || obj.v !== 1) return null;
      if (typeof obj.secret !== "string" || obj.secret.length < 16 || obj.secret.length > 128) return null;
      var port = Number(obj.port);
      if (!isFinite(port) || port < 1 || port + 11 > 65535) return null;
      return { host: typeof obj.host === "string" ? obj.host : "", port: port,
        secret: obj.secret, name: typeof obj.name === "string" ? obj.name : "" };
    } catch (e) { return null; }
  }

  // Fills secret/base port (and the name, if still empty) from a pasted
  // pairing code. Silent while typing an incomplete code; the explicit
  // button reports an invalid code by name.
  function applyPairing(form, explicit) {
    var input = fld(form, "pairing_code");
    var err = form.querySelector('[data-err="pairing_code"]');
    var code = input.value.trim();
    if (!code) {
      if (explicit && err) err.textContent = t("e_rnd_pairing");
      return false;
    }
    var parsed = parsePairing(code);
    if (!parsed) {
      if (explicit && err) { err.textContent = t("e_rnd_pairing"); input.focus(); }
      return false;
    }
    if (err) err.textContent = "";
    fld(form, "secret").value = parsed.secret;
    fld(form, "base_port").value = String(parsed.port);
    if (parsed.name && !fld(form, "name").value.trim()) fld(form, "name").value = parsed.name;
    if (form.dataset.pairingApplied !== code) {
      form.dataset.pairingApplied = code;
      toast(t("rnd_pairing_filled"), "ok");
    }
    return true;
  }

  function defaultRandomBase() {
    var used = usedPorts(null);
    for (var b = 7100; b + 11 <= 65535; b += 20) {
      var free = true;
      for (var i = 0; i < 12; i++) if (used[b + i]) { free = false; break; }
      if (free) return b;
    }
    return 7100;
  }

  function viewRandom() {
    var rt = rndEditId ? findRandom(rndEditId) : null;
    if (rndEditId && !rt) rndEditId = null;
    var isEdit = !!rt;
    var role = rt ? rt.role : "iran";

    var form = el("form", { id: "rndForm", class: "stack", novalidate: true, onsubmit: onRandomSubmit, onchange: onRandomChange },
      el("label", { class: "field" },
        el("span", null, t("rnd_name")),
        el("input", { name: "name", autocomplete: "off", placeholder: t("rnd_name_ph"), value: rt ? (rt.name || "") : "" }),
        el("span", { class: "hint" }, t("rnd_name_hint")),
        fieldErr("name")),
      el("div", { class: "field" },
        el("span", { class: "chk" }, t("server_role")),
        el("div", { class: "seg", role: "radiogroup", "aria-label": t("server_role") },
          el("label", { class: "opt" }, el("input", { type: "radio", name: "role", value: "iran", checked: role === "iran", disabled: isEdit }), el("span", null, t("rnd_role_iran_opt"))),
          el("label", { class: "opt" }, el("input", { type: "radio", name: "role", value: "eu", checked: role === "eu", disabled: isEdit }), el("span", null, t("rnd_role_eu_opt"))))),
      el("label", { class: "field", "data-role": "iran", hidden: role !== "iran" },
        el("span", null, t("rnd_peer")),
        el("input", { name: "peer", dir: "ltr", autocomplete: "off", spellcheck: "false", placeholder: "203.0.113.10", value: rt ? (rt.peer || "") : "" }),
        el("span", { class: "hint" }, t("rnd_peer_hint")),
        fieldErr("peer")),
      el("div", { class: "field", "data-role": "eu", hidden: role !== "eu" },
        el("span", null, t("rnd_pairing_lbl")),
        el("textarea", { name: "pairing_code", dir: "ltr", rows: "2", autocomplete: "off", spellcheck: "false",
          placeholder: t("rnd_pairing_ph"),
          oninput: function (e) { applyPairing(e.currentTarget.closest("form"), false); } }),
        el("span", { class: "hint" }, t("rnd_pairing_hint")),
        fieldErr("pairing_code"),
        el("div", { class: "row" },
          btn(t("rnd_pairing_apply"), { small: true, onclick: function (e) { applyPairing(e.currentTarget.closest("form"), true); } }))),
      el("label", { class: "field" },
        el("span", null, t("rnd_base")),
        el("input", { name: "base_port", dir: "ltr", inputmode: "numeric", autocomplete: "off", placeholder: "7100",
          value: String(rt && rt.base_port != null ? rt.base_port : defaultRandomBase()) }),
        el("span", { class: "hint" }, t("rnd_base_hint")),
        fieldErr("base_port")),
      el("label", { class: "field" },
        el("span", null, t("secret_lbl")),
        el("div", { class: "row" },
          el("input", { name: "secret", type: "password", dir: "ltr", autocomplete: "off", spellcheck: "false", placeholder: t("secret_ph"), value: rt ? (rt.secret || "") : "" }),
          btn(t("show"), { small: true, onclick: function (e) {
            var input = fld(e.currentTarget.closest("form"), "secret");
            var show = input.type === "password";
            input.type = show ? "text" : "password";
            e.currentTarget.textContent = show ? t("hide") : t("show");
          } }),
          btn(t("generate"), { small: true, onclick: function (e) {
            var input = fld(e.currentTarget.closest("form"), "secret");
            var fill = function () {
              var bytes = new Uint8Array(24);
              if (!(window.crypto || {}).getRandomValues) { toast(t("e_secret_crypto"), "error"); return; } crypto.getRandomValues(bytes);
              input.value = Array.prototype.map.call(bytes, function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
              input.focus(); input.select();
            };
            if (!input.value.trim()) { fill(); return; }
            confirmDlg(t("c_secret_t"), t("c_secret_b"), t("generate"), "primary")
              .then(function (ok) { if (ok) fill(); });
          } })),
        el("span", { class: "hint" }, t("rnd_secret_hint")),
        fieldErr("secret")),
      el("div", { class: "stack", "data-role": "iran", hidden: role !== "iran" },
        el("label", { class: "chk" },
          el("input", { type: "checkbox", name: "auto_sync", checked: role === "iran" ? (!rt || rt.auto_sync !== false) : false }),
          el("span", null, t("rnd_auto_sync"))),
        el("label", { class: "field", id: "rndPortsField", hidden: role === "iran" && (!rt || rt.auto_sync !== false) },
          el("span", null, t("rnd_manual_ports")),
          el("input", { name: "manual_ports", dir: "ltr", autocomplete: "off", spellcheck: "false", placeholder: "443, 2083",
            value: rt && Array.isArray(rt.manual_ports) ? rt.manual_ports.join(", ") : "" }),
          el("span", { class: "hint" }, t("rnd_manual_hint")),
          fieldErr("manual_ports"))),
      el("div", { class: "row end" },
        isEdit ? btn(t("cancel"), { onclick: function () { rndEditId = null; renderView(); } }) : null,
        el("button", { type: "submit", class: "btn primary", id: "rndSave" }, t("save"))));

    var intro = card(t("rnd_intro_t"),
      el("div", { class: "stack" },
        el("p", { class: "muted rnd-intro" }, t("rnd_intro")),
        el("div", { class: "rnd-transports" }, RND_PATHS.map(function (d) {
          return el("span", { class: "rnd-transport" }, el("strong", { class: "mono" }, d.label), el("span", null, t(d.desc)));
        }))));

    var pairingCard = null;
    if (rndPairing && rndPairing.code) {
      pairingCard = card(t("rnd_code_t") + (rndPairing.name ? " · " + rndPairing.name : ""),
        el("div", { class: "stack" },
          el("div", { class: "row rnd-code-row" },
            el("div", { class: "rnd-code mono", dir: "ltr" }, rndPairing.code),
            btn(t("copy"), { kind: "primary", small: true, onclick: function () { copyText(rndPairing.code); } })),
          el("p", { class: "hint" }, t("rnd_code_hint")),
          el("div", { class: "row end" },
            btn(t("done"), { small: true, onclick: function () { rndPairing = null; renderView(); } }))));
    }

    return el("div", { class: "page" },
      intro,
      pairingCard,
      el("div", { id: "rndFormCard" },
        card(isEdit ? t("rnd_edit") + " · " + (rt.name || "") : t("rnd_new"), form,
          isEdit ? t("rnd_edit_hint") : t("rnd_setup_hint"))),
      card(t("rnd_list_t"), el("div", { id: "rndList" }), t("rnd_list_hint")));
  }

  function onRandomChange(e) {
    var form = e.currentTarget;
    if (e.target.name === "role") {
      var role = e.target.value;
      $$("[data-role]", form).forEach(function (n) { n.hidden = n.getAttribute("data-role") !== role; });
    }
    if (e.target.name === "auto_sync") {
      var f = form.querySelector("#rndPortsField");
      if (f) f.hidden = !!e.target.checked;
    }
  }

  function randomMatches(rt) {
    if (!searchQuery) return true;
    var run = rt.runtime || {};
    var hay = [rt.name || "", rt.role === "eu" ? "eu europe خارجی اروپا" : "iran ایران",
      rt.peer || "", rt.base_port, run.active || "", transportLabel(run.active),
      rt.running ? "running فعال" : "stopped متوقف",
      (rt.manual_ports || []).join(" "), (run.public_ports || []).join(" "),
      (run.conflicts || []).map(function (cf) { return cf.port; }).join(" ")].join(" ").toLowerCase();
    return hay.indexOf(searchQuery) !== -1;
  }

  function renderRandomList() {
    var wrap = $("#rndList");
    if (!wrap) return;
    var list = (state.random || []).filter(randomMatches);
    if (!list.length) {
      if (searchQuery) { wrap.replaceChildren(el("p", { class: "muted rnd-empty" }, t("no_results"))); return; }
      wrap.replaceChildren(el("div", { class: "stack" },
        el("p", null, el("strong", null, t("rnd_empty_t"))),
        el("ol", { class: "rnd-steps" },
          [t("rnd_step1"), t("rnd_step2"), t("rnd_step3"), t("rnd_step4")].map(function (s) { return el("li", null, s); }))));
      return;
    }
    wrap.replaceChildren.apply(wrap, list.map(randomItem));
  }

  function pathChip(def, rt) {
    var run = rt.runtime || null;
    var p = null;
    if (run && Array.isArray(run.paths)) {
      for (var i = 0; i < run.paths.length; i++) if (run.paths[i].name === def.name) { p = run.paths[i]; break; }
    }
    var st = p ? p.state : null;
    var isActive = st === "active" || (!!run && run.active === def.name && st !== "down" && !!st);
    var tone = isActive || st === "up" ? "ok" : st === "testing" || st === "standby" ? "warn" : st === "down" ? "bad" : "";
    var stateText = isActive ? t("rnd_path_active")
      : st ? t("rnd_path_" + st)
      : rt.running ? t("rnd_path_unknown") : t("stopped");
    var ping = p && typeof p.ping_ms === "number" && p.ping_ms >= 0 ? Math.round(p.ping_ms) + " ms" : "—";
    var score = p && typeof p.score === "number" && isFinite(p.score)
      ? String(Math.round(p.score * 10) / 10) : "—";
    return el("div", { class: "rnd-path" + (isActive ? " active" : "") + (st === "down" ? " down" : "") },
      el("div", { class: "rnd-path-h" },
        el("strong", { class: "mono" }, def.label),
        badge(stateText, tone)),
      el("p", { class: "muted sm" }, t(def.desc)),
      el("div", { class: "rnd-path-m mono" },
        el("span", null, t("rnd_ping") + " " + ping),
        el("span", null, t("rnd_score") + " " + score),
        rt.base_port != null ? el("span", null, def.proto + " " + (rt.base_port + def.off)) : null),
      p && p.error ? el("p", { class: "rnd-path-err", title: p.error }, p.error) : null);
  }

  function randomItem(rt) {
    var run = rt.runtime || null;
    var isBusy = !!busy["rnd:" + rt.id];
    var base = rt.base_port;
    var rangePorts = function (proto) {
      return RND_PATHS.filter(function (d) { return d.proto === proto; })
        .map(function (d) { return base + d.off; })
        .sort(function (a, b) { return a - b; }).join(", ");
    };
    var rangeText = base != null
      ? t("rnd_range", { tcp: rangePorts("TCP"), udp: rangePorts("UDP") })
      : "—";
    var publicCell;
    if (rt.role === "eu") publicCell = el("span", { class: "muted sm" }, t("public_on_iran"));
    else if (run && run.public_ports && run.public_ports.length) publicCell = el("span", { class: "mono" }, run.public_ports.join(", "));
    else if (!rt.auto_sync && rt.manual_ports && rt.manual_ports.length) publicCell = el("span", { class: "mono" }, rt.manual_ports.join(", "));
    else publicCell = el("span", { class: "muted" }, t("public_none"));

    var meta = [
      [t("col_role"), badge(t(rt.role === "eu" ? "eu_server" : "iran_server"), rt.role === "eu" ? "info" : "warn")],
      [t("col_peer"), rt.role === "iran"
        ? el("span", { class: "mono" }, rt.peer || "—")
        : el("span", { class: "muted sm" }, t("rnd_listens"))],
      [t("rnd_base"), el("span", null, el("span", { class: "mono" }, base != null ? String(base) : "—"),
        el("span", { class: "muted sm rnd-range mono" }, rangeText))],
      [t("col_public"), publicCell],
      [t("col_status"), el("span", null,
        run && run.peer_connected ? t("peer_connected") : rt.running ? t("peer_waiting") : t("stopped"),
        run && run.updated_at ? el("span", { class: "muted sm" }, " · " + t("updated") + " " + fmtTime(new Date(run.updated_at * 1000))) : null)]
    ];

    var notes = [];
    if (rt.error) notes.push(el("div", { class: "note-box" }, t("rnd_last_error") + ": " + rt.error));
    if (run && run.conflicts) {
      run.conflicts.forEach(function (cf) { notes.push(el("div", { class: "conflict-note" }, conflictText(cf))); });
    }

    var acts = [
      btn(rt.running ? t("stop") : t("start"), { kind: rt.running ? "plain" : "primary", small: true, disabled: isBusy,
        onclick: function () { runRandomAction(rt, rt.running ? "stop" : "start"); } }),
      btn(t("restart"), { small: true, disabled: isBusy || !rt.running,
        onclick: function () { runRandomAction(rt, "restart"); } }),
      btn(t("logs"), { small: true, onclick: function () { openRandomLogs(rt); } }),
      rt.pairing_code ? btn(t("rnd_copy_code"), { small: true, onclick: function () { copyText(rt.pairing_code); } }) : null,
      btn(t("edit"), { small: true, disabled: isBusy, onclick: function () { editRandom(rt.id); } }),
      btn(t("delete"), { kind: "danger", small: true, disabled: isBusy,
        onclick: function () { runRandomAction(rt, "delete"); } })
    ];

    return el("article", { class: "rnd-item" + (isBusy ? " busy" : "") },
      el("div", { class: "rnd-item-h" },
        el("h3", null, rt.name || t("nav_random")),
        el("div", { class: "row" },
          rndStateBadge(rt),
          run && run.active ? badge(t("rnd_active_path", { x: transportLabel(run.active) }), "ok")
            : rt.running ? badge(t("rnd_no_active"), "warn") : null,
          badge(rt.secret ? t("secret_set") : t("secret_missing"), rt.secret ? "info" : "warn"))),
      el("div", { class: "rnd-meta" }, meta.map(function (m) {
        return el("div", { class: "rnd-meta-i" }, el("span", { class: "muted sm" }, m[0]), el("div", null, m[1]));
      })),
      notes.length ? el("div", { class: "stack rnd-notes" }, notes) : null,
      el("p", { class: "muted sm rnd-paths-t" }, t("rnd_paths_t")),
      el("div", { class: "rnd-paths" }, RND_PATHS.map(function (d) { return pathChip(d, rt); })),
      el("div", { class: "acts rnd-acts" }, acts));
  }

  function editRandom(id) {
    rndEditId = id;
    renderView();
    var cardEl = $("#rndFormCard");
    if (cardEl && cardEl.scrollIntoView) cardEl.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function runRandomAction(rt, action) {
    var key = "rnd:" + rt.id;
    if (busy[key]) return;
    var run = function () {
      busy[key] = true;
      renderRandomList();
      var ok = false;
      var req = action === "delete"
        ? api("DELETE", "/random/" + encodeURIComponent(rt.id))
        : api("POST", "/random/" + encodeURIComponent(rt.id) + "/" + action);
      req.then(function () {
        ok = true;
        toast((rt.name || t("nav_random")) + " · " + t("done_" + action), "ok");
      }, function (err) {
        toast(err.message, "error");
      }).then(function () {
        delete busy[key];
        return refresh();
      }).then(function () {
        if (ok && action === "delete" && String(rndEditId) === String(rt.id)) {
          rndEditId = null;
          renderView();
          return;
        }
        renderRandomList();
      });
    };
    if (action === "delete") {
      confirmDlg(t("c_del_t", { x: rt.name || t("nav_random") }), t("c_del_b"), t("delete_ok"), "danger")
        .then(function (ok) { if (ok) run(); });
    } else run();
  }

  function validateRandom(role, v, id, existing) {
    var errors = {};
    var payload = { name: v.name, role: role, peer: "", base_port: null, secret: v.secret,
      manual_ports: [], auto_sync: false, pairing_code: v.pairing_code || "" };

    if (!v.name || v.name.length > 48) errors.name = t("e_rnd_name");

    if (role === "iran") {
      var peer = v.peer.toLowerCase();
      if (!IPV4.test(peer) && !HOST.test(peer)) errors.peer = t("e_rnd_peer");
      else payload.peer = peer;
    } else if (existing && existing.peer) {
      payload.peer = existing.peer;
    }

    var base = /^\d{1,5}$/.test(v.base_port) ? Number(v.base_port) : null;
    if (base === null || base < 1 || base + 11 > 65535) errors.base_port = t("e_rnd_base");
    else if (base <= 80 && 80 <= base + 11) errors.base_port = t("e_rnd_base80");
    else {
      var used = usedPorts(id);
      for (var i = 0; i < 12 && !errors.base_port; i++) {
        if (used[base + i]) errors.base_port = t("e_used", { p: base + i, who: used[base + i] });
      }
      if (!errors.base_port) payload.base_port = base;
    }

    if (!v.secret || !/^[A-Za-z0-9._~+/=:-]{16,128}$/.test(v.secret)) {
      errors.secret = t("e_rnd_secret");
    }

    if (role === "iran") {
      payload.auto_sync = !!v.auto_sync;
      if (v.auto_sync) {
        // Manual field is hidden: keep any previously saved ports.
        if (existing && Array.isArray(existing.manual_ports)) payload.manual_ports = existing.manual_ports.slice();
      } else {
        var parts = v.manual_ports.split(/[,،\s]+/).filter(Boolean);
        if (!parts.length) errors.manual_ports = t("e_rnd_manual");
        else {
          var nums = [];
          for (var j = 0; j < parts.length && !errors.manual_ports; j++) {
            var n = parsePort(parts[j]);
            if (n === null) errors.manual_ports = t("e_rnd_manual");
            else if (n === 80) errors.manual_ports = t("e_port80");
            else if (base !== null && n >= base && n <= base + 11) errors.manual_ports = t("e_rnd_manual_conflict", { p: n });
            else if (usedPorts(id)[n]) errors.manual_ports = t("e_used", { p: n, who: usedPorts(id)[n] });
            else if (nums.indexOf(n) === -1) nums.push(n);
          }
          if (!errors.manual_ports) payload.manual_ports = nums.sort(function (x, y) { return x - y; });
        }
      }
    }
    return { errors: errors, payload: payload };
  }

  function onRandomSubmit(e) {
    e.preventDefault();
    var form = e.currentTarget;
    clearErrors(form);
    var role = fld(form, "role").value;
    var existing = rndEditId ? findRandom(rndEditId) : null;
    var pairingInput = fld(form, "pairing_code").value.trim();
    if (role === "eu" && pairingInput) {
      // A pasted code must be readable before anything is saved; a valid
      // one also fills the secret/base port fields it describes.
      if (!applyPairing(form, true)) return;
    }
    var res = validateRandom(role, {
      name: fld(form, "name").value.trim(),
      peer: normDigits(fld(form, "peer").value.trim()),
      base_port: normDigits(fld(form, "base_port").value.trim()),
      secret: fld(form, "secret").value.trim(),
      auto_sync: fld(form, "auto_sync").checked,
      manual_ports: normDigits(fld(form, "manual_ports").value.trim()),
      pairing_code: role === "eu" ? (pairingInput || (existing && existing.pairing_code) || "") : ""
    }, rndEditId, existing);
    if (Object.keys(res.errors).length) { showErrors(form, res.errors); return; }

    var save = $("#rndSave");
    save.disabled = true;
    var savedOk = false;
    var resp = null;
    var req = existing
      ? api("PUT", "/random/" + encodeURIComponent(existing.id), res.payload)
      : api("POST", "/random", res.payload);
    req.then(function (d) {
      savedOk = true;
      resp = d || {};
      toast(res.payload.name + " · " + t("saved"), "ok");
    }, function (err) {
      toast(err.message, "error");
    }).then(function () {
      if (!savedOk) { save.disabled = false; return null; } // keep typed values + edit mode
      return refresh();
    }).then(function () {
      if (!savedOk) return;
      var saved = resp.id != null ? findRandom(resp.id) : existing ? findRandom(existing.id) : null;
      var code = resp.pairing_code || (saved && saved.pairing_code) || "";
      rndPairing = code ? { name: res.payload.name, code: code } : null;
      rndEditId = null;
      renderView();
    });
  }

  /* ============================================================
     VIEW: SETTINGS
     ============================================================ */
  function viewSettings() {
    var m = state.meta || {};
    var hc = state.healthcheck || {};
    var bbr = state.bbr || {};

    var addr = el("form", { class: "stack", novalidate: true, onsubmit: onAddressSubmit },
      el("label", { class: "field" }, el("span", null, t("addr_lbl")),
        el("input", { name: "address", dir: "ltr", autocomplete: "off", spellcheck: "false", placeholder: "panel.example.com", value: m.panel_address || "" }),
        fieldErr("address")),
      el("label", { class: "field" }, el("span", null, t("port_lbl")),
        el("input", { name: "port", dir: "ltr", inputmode: "numeric", autocomplete: "off", spellcheck: "false", value: String(m.panel_port || 8443) }),
        fieldErr("port")),
      el("p", { class: "hint" }, t("addr_hint")),
      el("p", { class: "hint" }, t("port_hint")),
      el("div", { class: "row end" }, el("button", { type: "submit", class: "btn primary", id: "addrSave", disabled: addrBusy }, t("save_addr"))));

    var acc = el("form", { class: "stack", novalidate: true, onsubmit: onAccountSubmit },
      el("label", { class: "field" }, el("span", null, t("username_lbl")),
        el("input", { name: "username", dir: "ltr", autocomplete: "username", autocapitalize: "off", spellcheck: "false", value: m.username || "" }),
        fieldErr("username")),
      el("label", { class: "field" }, el("span", null, t("cur_pw")),
        el("input", { name: "current", type: "password", dir: "ltr", autocomplete: "current-password" }), fieldErr("current")),
      el("label", { class: "field" }, el("span", null, t("new_pw")),
        el("input", { name: "newpw", type: "password", dir: "ltr", autocomplete: "new-password" }),
        el("span", { class: "hint" }, t("pw_hint")), fieldErr("newpw")),
      el("label", { class: "field" }, el("span", null, t("conf_pw")),
        el("input", { name: "confirm", type: "password", dir: "ltr", autocomplete: "new-password" }), fieldErr("confirm")),
      el("p", { class: "hint" }, t("account_hint")),
      el("div", { class: "row end" }, el("button", { type: "submit", class: "btn primary" }, t("save_account"))));

    tuningNote = el("p", { class: "muted " + tuningKind }, tuningMsg);
    var tuning = el("div", { class: "stack" },
      el("p", { class: "muted" }, bbr.available ? t("bbr_yes") : t("bbr_no")),
      el("div", { class: "row" }, badge(bbr.active ? t("bbr_on") : t("bbr_off"), bbr.active ? "ok" : "")),
      tuningNote,
      el("div", { class: "row end" },
        el("button", { type: "button", class: "btn primary", id: "tuneBtn", disabled: !!bbr.active || tuningBusy, onclick: onTune }, t("apply_tuning")),
        el("button", { type: "button", class: "btn plain", id: "untuneBtn", disabled: !bbr.active || tuningBusy, onclick: onDisableBBR }, t("disable_bbr"))));

    var reconnect = el("form", { class: "stack", novalidate: true, onsubmit: onReconnectSubmit },
      el("label", { class: "chk" }, el("input", { type: "checkbox", name: "enabled", checked: !!hc.enabled }), el("span", null, t("reconn_lbl"))),
      el("div", { class: "row end" }, el("button", { type: "submit", class: "btn primary" }, t("save_reconnect"))));


    return el("div", { class: "page" },
      el("div", { class: "grid2" },
        card(t("settings_addr"), addr),
        card(t("account"), acc)),
      el("div", { class: "grid2" },
        card(t("tuning"), tuning),
        card(t("reconn_title"), reconnect)));
  }

  // Background jobs (certificate, tuning, redirect probe) capture the
  // current generation; showLogin bumps it, so a job finishing after
  // sign-out must not toast, render or redirect on the login page.
  function jobAlive(gen) { return session.authed && gen === jobGen; }
  function setAddrBusy(v) {
    addrBusy = v;
    var b = $("#addrSave");
    if (b) b.disabled = v;
  }
  function setTuningBusy(v) {
    tuningBusy = v;
    var active = !!(state.bbr && state.bbr.active);
    var on = $("#tuneBtn"), off = $("#untuneBtn");
    if (on) on.disabled = active || v;
    if (off) off.disabled = !active || v;
  }

  function onAddressSubmit(e) {
    e.preventDefault();
    if (addrBusy) return;
    var form = e.currentTarget;
    var v = normDigits(fld(form, "address").value.trim().toLowerCase());
    var pRaw = normDigits(fld(form, "port").value.trim());
    var p = parseInt(pRaw, 10);
    clearErrors(form);
    var errs = {};
    var isIP = IPV4.test(v);
    var m = state.meta || {};
    if (!v || (!isIP && !HOST.test(v))) errs.address = t("e_addr");
    if (!/^\d+$/.test(pRaw) || p < 1 || p > 65535 || p === 80) errs.port = t("e_panel_port");
    else if (p !== m.panel_port) {
      // A new panel port must not collide with a tunnel port. (p differs
      // from the current panel port here, so a hit in usedPorts is a tunnel.)
      var used = usedPorts(null);
      if (used[p]) errs.port = t("e_used", { p: p, who: used[p] });
    }
    if (Object.keys(errs).length) { showErrors(form, errs); return; }

    var portChanged = p !== m.panel_port;
    var addrChanged = v !== (m.panel_address || "");
    if (!portChanged && !addrChanged) { toast(t("nothing_changed"), "ok"); return; }

    confirmDlg(t("c_addr_t"), t("c_addr_full", { a: v, p: p }), t("confirm"), "primary").then(function (ok) {
      if (!ok || !session.authed) return;
      var gen = jobGen;
      setAddrBusy(true);
      if (!addrChanged) {
        // Port-only change: no certificate work, whatever the address type.
        applyPanelSettings({ port: p }, v, p, portChanged, false, gen);
      } else if (isIP) {
        applyPanelSettings({ address: v, port: p }, v, p, portChanged, addrChanged, gen);
      } else {
        toast(t("domain_wait"), "ok");
        api("POST", "/domain", { address: v }).then(function () {
          if (jobAlive(gen)) waitForDomain(v, p, portChanged, 0, gen);
        }, function (err) {
          if (!jobAlive(gen)) return;
          setAddrBusy(false);
          toast(err.message, "error");
        });
      }
    });
  }

  // Saves the address and/or port. A port change restarts the panel service,
  // so the browser is sent to the new address after a short delay.
  function redirectWhenReady(host, p, gen) {
    if (!jobAlive(gen)) return;
    var url = "https://" + host + ":" + p + "/";
    toast(t("waiting_panel"), "ok");
    // An IP address uses a self-signed certificate, so the probe can
    // never succeed: redirect after a few tries instead of ~95 seconds.
    var isIP = IPV4.test(host);
    var maxTries = isIP ? 5 : 45;
    var delay = isIP ? 1500 : 2000;
    var tries = 0;
    var attempt = function () {
      if (!jobAlive(gen)) return;
      tries++;
      // no-cors: any answer (even opaque) means the panel is up there.
      fetch(url + "healthz", { mode: "no-cors", cache: "no-store" }).then(function () {
        if (jobAlive(gen)) window.location.href = url;
      }, function () {
        if (!jobAlive(gen)) return;
        if (tries >= maxTries) { window.location.href = url; return; }
        setTimeout(attempt, delay);
      });
    };
    setTimeout(attempt, isIP ? 1500 : 2500);
  }

  function applyPanelSettings(body, host, p, portChanged, addrChanged, gen) {
    return api("POST", "/settings", body).then(function () {
      if (!jobAlive(gen)) return;
      toast(t("addr_saved"), "ok");
      if (!portChanged && !addrChanged) {
        setAddrBusy(false);
        return refresh().then(function () { if (jobAlive(gen)) renderView(); });
      }
      if (portChanged) toast(t("port_restarting", { p: p }), "ok");
      redirectWhenReady(host, p, gen); // stays busy: page is leaving
    }, function (err) {
      if (!jobAlive(gen)) return;
      setAddrBusy(false);
      toast(err.message, "error");
    });
  }

  // Polls the domain certificate job until it finishes.
  function waitForDomain(host, p, portChanged, tries, gen) {
    if (!jobAlive(gen)) return;
    api("GET", "/domain/status").then(function (st) {
      if (!jobAlive(gen)) return;
      if (st.state === "running") {
        if (tries >= 200) { setAddrBusy(false); toast(t("domain_timeout"), "error"); return; }
        setTimeout(function () { waitForDomain(host, p, portChanged, tries + 1, gen); }, 2000);
        return;
      }
      if (st.state !== "done") {
        setAddrBusy(false);
        toast(st.message || t("domain_failed"), "error");
        return;
      }
      if (portChanged) { applyPanelSettings({ port: p }, host, p, true, true, gen); return; }
      toast(st.message || t("addr_saved"), "ok");
      redirectWhenReady(host, p, gen);
    }, function (err) {
      if (!jobAlive(gen)) return;
      setAddrBusy(false);
      toast(err.message, "error");
    });
  }

  function onAccountSubmit(e) {
    e.preventDefault();
    var form = e.currentTarget;
    var user = fld(form, "username").value.trim();
    var cur = fld(form, "current").value;
    var nw = fld(form, "newpw").value;
    var cf = fld(form, "confirm").value;
    clearErrors(form);
    var errors = {};
    if (!USER.test(user)) errors.username = t("e_user");
    if (!cur) errors.current = t("e_cur");
    if (nw) {
      if (nw.length < CFG.MIN_PASSWORD) errors.newpw = t("e_newpw");
      else if (nw === cur) errors.newpw = t("e_same_pw");
      else if (nw !== cf) errors.confirm = t("e_match");
    } else if (cf) {
      errors.confirm = t("e_match");
    }
    if (Object.keys(errors).length) { showErrors(form, errors); return; }
    confirmDlg(t("c_acc_t"), t("c_acc_b"), t("confirm"), "primary").then(function (ok) {
      if (!ok) return;
      api("POST", "/account", { current: cur, username: user, new_password: nw || null }).then(function () {
        showLogin(t("account_saved"));
      }, function (err) {
        showErrors(form, { current: err.message });
      });
    });
  }

  function onReconnectSubmit(e) {
    e.preventDefault();
    var enabled = !!fld(e.currentTarget, "enabled").checked;
    api("POST", "/healthcheck", { enabled: enabled }).then(function () {
      toast(t("reconnect_saved"), "ok");
      return refresh();
    }, function (err) {
      // state.healthcheck still holds the server value; the render
      // below resets the checkbox to it instead of the failed toggle.
      toast(err.message, "error");
    }).then(function () { if (session.authed && !viewHasFocus()) renderView(); });
  }

  // Tuning runs in the background on the server. The page follows its progress.
  var tuningNote = null;
  var tuningMsg = "";
  var tuningKind = "";
  function setTuningNote(msg, kind) {
    tuningMsg = msg;
    tuningKind = kind || "";
    if (tuningNote) {
      tuningNote.textContent = msg;
      tuningNote.className = "muted " + tuningKind;
    }
  }
  function startTuning(path) {
    if (tuningBusy || !session.authed) return;
    var gen = jobGen;
    setTuningBusy(true);
    api("POST", path).then(function () {
      if (!jobAlive(gen)) return;
      setTuningNote(t("tuning_running"), "");
      pollTuning(gen);
    }, function (err) {
      if (!jobAlive(gen)) return;
      setTuningBusy(false);
      toast(err.message, "error");
    });
  }
  function onTune() {
    if (tuningBusy) return;
    confirmDlg(t("c_tune_t"), t("c_tune_b"), t("confirm"), "primary").then(function (ok) {
      if (ok) startTuning("/optimize");
    });
  }
  function pollTuning(gen) {
    if (!jobAlive(gen)) return;
    api("GET", "/optimize/status").then(function (s) {
      if (!jobAlive(gen)) return;
      if (s.state === "running") {
        setTuningNote(s.message || t("tuning_running"), "");
        setTimeout(function () { pollTuning(gen); }, 1500);
        return;
      }
      var kind = s.state === "done" ? "ok-text" : s.state === "partial" ? "warn-text" : "bad-text";
      var msg = s.message || (s.state === "done" ? t("tuning_done") : t("req_failed"));
      setTuningNote(msg, kind);
      toast(msg, s.state === "done" ? "ok" : s.state === "partial" ? "" : "error");
      return refresh().then(function () {
        if (!jobAlive(gen)) return;
        setTuningBusy(false);
        if (!viewHasFocus()) renderView();
      });
    }, function (err) {
      if (!jobAlive(gen)) return;
      setTuningBusy(false);
      toast(err.message, "error");
    });
  }

  function onDisableBBR() {
    if (tuningBusy) return;
    confirmDlg(t("c_untune_t"), t("c_untune_b"), t("confirm"), "primary").then(function (ok) {
      if (ok) startTuning("/optimize/disable");
    });
  }

  /* ============================================================
     VIEW: ABOUT
     ============================================================ */
  function viewAbout() {
    var feats = [
      ["feat_security", '<path d="M12 3l7 3v5c0 5-3.2 8.4-7 10-3.8-1.6-7-5-7-10V6z"/>'],
      ["feat_speed", '<path d="M13 2L4 14h6l-1 8 9-12h-6z"/>'],
      ["feat_stability", '<path d="M4 19V9m8 10V5m8 14v-8"/>'],
      ["feat_trust", '<circle cx="12" cy="9" r="5"/><path d="M8.5 13.5L6 21l6-3 6 3-2.5-7.5"/>']
    ].map(function (f) {
      var svg = el("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
      svg.innerHTML = f[1];
      return el("div", null, svg, t(f[0]));
    });
    return el("div", { class: "page" },
      el("section", { class: "card about" },
        el("div", { class: "bgimg", "aria-hidden": "true" }),
        el("div", { class: "veil2", "aria-hidden": "true" }),
        el("div", { class: "in" },
          el("img", { src: "/emblem.webp", alt: "" }),
          el("h2", { class: "latin" }, "HAKHAMANESH"),
          el("div", { class: "sub latin" }, "TUNNEL PANEL"),
          el("div", { class: "motto" }, t("about_motto").split("\n").map(function (line, i) {
            return i ? [el("br"), line] : line;
          })),
          el("p", { class: "desc" }, t("about_desc")),
          el("div", null, el("span", { class: "ver" }, t("version") + " " + fmtVersion(state.meta.version))),
          el("div", { class: "feats" }, feats),
          el("div", { class: "links" },
            el("a", { class: "btn primary", href: "https://t.me/HakhamanehTunnel", target: "_blank", rel: "noopener noreferrer" }, t("join_channel") + " · t.me/HakhamanehTunnel")),
          el("p", { class: "thanks" }, t("thanks")))));
  }

  /* ============================================================
     DIALOGS & LOGS
     ============================================================ */
  function confirmDlg(title, body, okLabel, tone) {
    var d0 = $("#confirmDlg");
    if (d0.open) return Promise.resolve(false); // never stack dialogs
    return new Promise(function (resolve) {
      var d = $("#confirmDlg");
      $("#cTitle").textContent = title;
      $("#cBody").textContent = body;
      var ok = $("#cOk");
      ok.textContent = okLabel;
      ok.className = "btn " + (tone || "primary");
      d.returnValue = "";
      var done = function () { d.removeEventListener("close", done); resolve(d.returnValue === "ok"); };
      d.addEventListener("close", done);
      d.showModal();
    });
  }

  function openLogs(id) {
    logsId = id;
    logsPath = "/profiles/" + id + "/logs";
    $("#lTitle").textContent = t("logs_t", { x: labelOf(id) });
    var dlg = $("#logsDlg");
    if (!dlg.open) dlg.showModal();
    loadLogs();
  }
  function openRandomLogs(rt) {
    logsId = "rnd:" + rt.id;
    logsPath = "/random/" + encodeURIComponent(rt.id) + "/logs";
    $("#lTitle").textContent = t("logs_t", { x: rt.name || t("nav_random") });
    var dlg = $("#logsDlg");
    if (!dlg.open) dlg.showModal();
    loadLogs();
  }
  function loadLogs() {
    var pre = $("#lBody");
    if (!logsId) return;
    var id = logsId;
    var token = ++logsReq; // only the newest request may write
    var wasBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
    pre.textContent = t("loading");
    var fresh = function () {
      return token === logsReq && logsId === id && $("#logsDlg").open;
    };
    api("GET", logsPath).then(function (d) {
      if (!fresh()) return;
      pre.textContent = (d && d.text) || t("no_output");
      if (wasBottom) pre.scrollTop = pre.scrollHeight;
    }, function (err) { if (fresh()) pre.textContent = err.message; });
  }

  /* ============================================================
     EVENTS & BOOT
     ============================================================ */
  function bind() {
    $("#loginForm").addEventListener("submit", onLogin);
    $("#eye").addEventListener("click", function () {
      var input = $("#lgPass");
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      this.setAttribute("aria-pressed", String(show));
      this.textContent = show ? t("hide") : t("show");
    });
    $$("[data-set-lang]").forEach(function (b) {
      b.addEventListener("click", function () { setLanguage(b.getAttribute("data-set-lang")); });
    });
    $("#logoutBtn").addEventListener("click", function () { signOut(t("signed_out")); });
    $("#menuBtn").addEventListener("click", function () {
      if (document.body.classList.contains("nav-open")) closeNav(); else openNav();
    });
    $("#scrim").addEventListener("click", closeNav);
    $("#lReload").addEventListener("click", loadLogs);
    $("#logsDlg").addEventListener("close", function () { logsReq++; logsId = null; logsPath = null; });
    document.addEventListener("click", function (e) {
      var b = e.target.closest && e.target.closest("[data-close]");
      if (b) b.closest("dialog").close();
    });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeNav(); });
    ["#confirmDlg", "#logsDlg"].forEach(function (sel) {
      var dlg = $(sel);
      dlg.addEventListener("click", function (e) {
        var r = dlg.getBoundingClientRect();
        if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) dlg.close();
      });
    });
    ["pointerdown", "keydown", "scroll"].forEach(function (evt) {
      document.addEventListener(evt, function () { lastActivity = Date.now(); }, { passive: true, capture: true });
    });
    window.addEventListener("hashchange", function () { if (session.authed) renderView(); });
    $("#nav").addEventListener("click", function (e) {
      if (e.target.closest && e.target.closest("a")) closeNav();
    });
    window.addEventListener("resize", function () {
      if (window.innerWidth > 900) closeNav();
    });
    $("#searchBox").addEventListener("keydown", function (e) {
      if (e.key === "Escape" && this.value) {
        this.value = "";
        searchQuery = "";
        renderTunnelList();
        renderRandomList();
      }
    });
    $("#searchBox").addEventListener("input", function () {
      searchQuery = normDigits(this.value).trim().toLowerCase();
      if (route() === "random") renderRandomList();
      else if (searchQuery && route() !== "tunnels") go("tunnels");
      else renderTunnelList();
    });
  }

  function tickClock() {
    var time = $("#clockTime"), date = $("#clockDate");
    if (!time || !date) return;
    var now = new Date();
    try {
      time.textContent = now.toLocaleTimeString(lang === "fa" ? "fa-IR" : "en-GB",
        { hour: "2-digit", minute: "2-digit" });
      date.textContent = now.toLocaleDateString(lang === "fa" ? "fa-IR" : "en-GB",
        { weekday: "long", day: "numeric", month: "long", year: "numeric" });
    } catch (e) {
      time.textContent = pad(now.getHours()) + ":" + pad(now.getMinutes());
      date.textContent = now.toDateString();
    }
  }

  function checkSession() {
    var opts = { credentials: "same-origin", headers: { Accept: "application/json" } };
    if (window.AbortController) {
      var ctl = new AbortController();
      opts.signal = ctl.signal;
      setTimeout(function () { ctl.abort(); }, 10000);
    }
    fetch("/api/session", opts)
      .then(function (res) {
        if (bootProbeDone || session.authed) return; // manual login won the race
        bootProbeDone = true;
        if (res.ok) enterApp();
        else showLogin("");
      }, function () {
        if (bootProbeDone || session.authed) return;
        bootProbeDone = true;
        showLogin(t("unreachable"));
      });
  }

  function boot() {
    if (!location.hash) location.hash = "#/dashboard";
    bind();
    applyLanguage();
    // Show the login card right away; don't wait for /api/session.
    setTimeout(function () { $("#lgCard").classList.add("in"); }, 30);
    checkSession();
    setInterval(checkIdle, 15000);
    setInterval(liveTick, 2000);
    setInterval(tickClock, 1000);
    tickClock();
  }

  boot();
})();
