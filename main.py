import socket
import argparse
import concurrent.futures
import sys
import json
import ipaddress
import ssl
import subprocess
import re
import requests
import ftplib
from datetime import datetime
from tqdm import tqdm
from jinja2 import Template

# --- ЦВЕТА ---
GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RESET = "\033[0m"

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb"}

HTTP_PORTS = (80, 8080, 8000, 8888)
HTTPS_PORTS = (443, 8443)

SUBDOMAINS = ["www", "mail", "ftp", "admin", "webmail", "smtp", "pop", "ns1", "ns2", "cpanel", "autodiscover", "test", "dev", "blog", "vpn", "api", "cdn", "staging", "server", "chat", "proxy", "forum", "shop", "secure", "portal", "sql", "backup", "db"]

def get_os_by_ttl(ip: str) -> str:
    try:
        if sys.platform == "win32":
            cmd = ["ping", "-n", "1", "-w", "1000", ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", ip]
        output = subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=2).stdout
        match = re.search(r"[tT][tT][lL]=(\d+)", output)
        if match:
            ttl = int(match.group(1))
            if ttl <= 64: return "Linux/Unix"
            elif ttl <= 128: return "Windows"
            elif ttl <= 255: return "Network Device"
        return "Unknown"
    except Exception:
        return "Unknown"

def resolve(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as e:
        print(f"{RED}[!] Не удалось резолвить {target}: {e}{RESET}", file=sys.stderr)
        sys.exit(1)

def check_cve(banner: str) -> str:
    if not banner or len(banner) < 5:
        return ""
    
    match = re.search(r"([a-zA-Z0-9_\-]+)/([\d\.]+)", banner)
    if not match:
        return ""
    
    product = match.group(1).lower()
    version = match.group(2)
    
    # 🛑 ЧЕРНЫЙ СПИСОК: Если это протокол, а не софт — пропускаем
    blacklist = ["http", "https", "tcp", "udp", "smtp", "ftp"]
    if product in blacklist or len(product) < 3:
        return ""
    
    try:
        keyword = f"{product} {version}"
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}"
        headers = {"User-Agent": "Mini-Recon-Scanner/1.0"}
        response = requests.get(url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            if vulnerabilities:
                return vulnerabilities[0]["cve"]["id"]
    except Exception:
        pass
        
    return ""

def check_anonymous_ftp(ip: str, port: int = 21) -> str:
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=2)
        ftp.login('anonymous', 'anonymous@')
        ftp.quit()
        return "ANONYMOUS LOGIN SUCCESSFUL!"
    except Exception:
        return ""

def grab_banner(sock: socket.socket, port: int, target_ip: str) -> str:
    try:
        sock.settimeout(1.5)
        if port in HTTPS_PORTS:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=target_ip)
        
        if port in HTTP_PORTS or port in HTTPS_PORTS:
            request = f"GET / HTTP/1.1\r\nHost: {target_ip}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode())
            
        data = sock.recv(2048)
        decoded = data.decode(errors="ignore")
        
        if decoded.startswith("HTTP/"):
            for line in decoded.split("\r\n"):
                if line.lower().startswith("server:"):
                    return line.strip()[:80]
            return decoded.split("\r\n")[0][:80] 
        return decoded.strip().split("\n")[0][:80]
    except Exception:
        return ""
    finally:
        sock.close()

def scan_port_tcp(ip: str, port: int, timeout: float = 0.8) -> dict | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((ip, port))
        if code == 0:
            banner = grab_banner(s, port, ip)
            cve_info = ""
            
            if port == 21 and banner:
                ftp_result = check_anonymous_ftp(ip, port)
                if ftp_result:
                    banner += f" | {RED}{ftp_result}{RESET}"
            
            if banner:
                cve_info = check_cve(banner)
                if cve_info:
                    banner += f" | {RED}CVE: {cve_info}{RESET}"
            
            return {"port": port, "proto": "TCP", "banner": banner, "cve": cve_info}
    except Exception:
        pass
    finally:
        s.close()
    return None

def scan_port_udp(ip: str, port: int, timeout: float = 0.8) -> dict | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(b"", (ip, port))
        data, _ = s.recvfrom(1024)
        return {"port": port, "proto": "UDP", "banner": "Received response", "cve": ""}
    except ConnectionRefusedError:
        return None
    except socket.timeout:
        return {"port": port, "proto": "UDP", "banner": "Open|Filtered", "cve": ""}
    except Exception:
        return None
    finally:
        s.close()

def scan_host(ip: str, ports: list[int], workers: int = 100, timeout: float = 0.8, udp: bool = False):
    results = []
    scan_func = scan_port_udp if udp else scan_port_tcp
    proto_name = "UDP" if udp else "TCP"
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_func, ip, p, timeout): p for p in ports}
        with tqdm(total=len(ports), desc=f"Scanning {proto_name} on {ip}", unit="port", leave=False) as pbar:
            for fut in concurrent.futures.as_completed(futures):
                res = fut.result()
                if res:
                    results.append(res)
                pbar.update(1)
    return sorted(results, key=lambda x: x["port"])

def find_subdomains(domain: str):
    print(f"\n{CYAN}[*] Поиск поддоменов для {domain}...{RESET}")
    found = []
    
    # Оборачиваем список SUBDOMAINS в tqdm
    for sub in tqdm(SUBDOMAINS, desc="Searching subdomains", unit="sub", leave=False):
        full_domain = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(full_domain)
            # ВАЖНО: используем tqdm.write вместо print, чтобы не сломать полоску
            tqdm.write(f"{GREEN}[+] Найден: {full_domain} ({ip}){RESET}")
            found.append({"subdomain": full_domain, "ip": ip})
        except socket.gaierror:
            pass
            
    return found

def parse_ports(spec: str) -> list[int]:
    out = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        elif chunk.isdigit():
            out.add(int(chunk))
    return sorted(out)

def generate_html_report(all_found, subdomain_results, target_input):
    # Читаем HTML-шаблон из отдельного файла
    with open("report_template.html", "r", encoding="utf-8") as f:
        html_template = f.read()
    
    prepared_hosts = []
    for h in all_found:
        for p in h["open_ports"]:
            p["service"] = SERVICES.get(p["port"], "unknown")
        prepared_hosts.append(h)
    
    template = Template(html_template)
    html_content = template.render(
        target=target_input,
        date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        hosts=prepared_hosts,
        subdomains=subdomain_results
    )
    
    with open("scan_report.html", "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"{GREEN}[+] HTML-отчёт сохранён в scan_report.html{RESET}")

def main():
    # ... (весь код функции main остается без изменений, как в предыдущем сообщении)
    ap = argparse.ArgumentParser(description="Мини-сканер портов (учебный)")
    ap.add_argument("target", help="IP, домен или подсеть (например, 192.168.1.0/24)")
    ap.add_argument("-p", "--ports", default=None, help="Порты: '22,80,8000-8100'")
    ap.add_argument("-t", "--threads", type=int, default=100)
    ap.add_argument("--timeout", type=float, default=0.8)
    ap.add_argument("-s", "--subdomains", action="store_true", help="Искать поддомены")
    ap.add_argument("-u", "--udp", action="store_true", help="Сканировать UDP порты")
    args = ap.parse_args()

    ports = parse_ports(args.ports) if args.ports else COMMON_PORTS
    subdomain_results = []
    targets = []

    try:
        if "/" in args.target:
            network = ipaddress.ip_network(args.target, strict=False)
            print(f"{CYAN}[*] Сканируем подсеть: {network}{RESET}")
            for ip in network.hosts():
                targets.append(str(ip))
        else:
            ip = resolve(args.target)
            targets.append(ip)
            
            if args.subdomains:
                # --- ИСПРАВЛЕННЫЙ БЛОК ---
                try:
                    ipaddress.ip_address(args.target)
                    # Если сработало - значит это чистый IP, поддоменов нет
                    print(f"{YELLOW}[!] Вы передали IP. Поиск поддоменов работает только для доменов.{RESET}")
                except ValueError:
                    # Если вылезла ошибка ValueError - значит это ДОМЕН, ищем поддомены!
                    subdomain_results = find_subdomains(args.target)
    except ValueError as e:
        print(f"{RED}[!] Ошибка в формате цели: {e}{RESET}")
        sys.exit(1)

    print(f"\n{CYAN}[*] Портов к проверке: {len(ports)}{RESET}")
    print(f"{CYAN}[*] Старт: {datetime.now():%H:%M:%S}{RESET}\n")

    all_found = []
    
    for target_ip in targets:
        found = scan_host(target_ip, ports, args.threads, args.timeout, args.udp)
        if found:
            print(f"\n{CYAN}[*] Цель: {target_ip}{RESET}")
            os_guess = get_os_by_ttl(target_ip)
            if os_guess != "Unknown":
                print(f"{YELLOW}[*] Возможная ОС: {os_guess}{RESET}")

            print(f"{'PORT':<8}{'PROTO':<8}{'SERVICE':<12}BANNER")
            print("-" * 70)
            for r in found:
                svc = SERVICES.get(r["port"], "unknown")
                banner = r["banner"] or "-"
                print(f"{GREEN}{r['port']:<8}{r['proto']:<8}{svc:<12}{banner}{RESET}")
            print(f"\n{GREEN}[*] Открыто: {len(found)}{RESET}")
            
            all_found.append({"ip": target_ip, "os_guess": os_guess, "open_ports": found})

    report = {
        "target_input": args.target,
        "subdomains": subdomain_results,
        "scan_results": all_found
    }
    with open("scan_result.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)
    print(f"{GREEN}[+] Результаты сохранены в файл scan_result.json{RESET}")

    if all_found or subdomain_results:
        generate_html_report(all_found, subdomain_results, args.target)

if __name__ == "__main__":
    main()