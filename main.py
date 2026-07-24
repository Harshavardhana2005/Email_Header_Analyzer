import re
import sys
import mailparser
import requests

class EmailHeaderAnalyzer:
    """A digital forensics tool for analyzing email headers on macOS."""
    
    def __init__(self, eml_path):
        self.eml_path = eml_path
        self.parsed_mail = None

    def load_email(self):
        """Parse raw email file using mailparser."""
        try:
            self.parsed_mail = mailparser.parse_from_file(self.eml_path)
            return True
        except FileNotFoundError:
            print(f"[!] Error: File '{self.eml_path}' not found.")
            return False
        except Exception as e:
            print(f"[!] Parsing Error: {e}")
            return False

    def get_geoip_data(self, ip_address):
        """Perform GeoIP lookup on relay IPs."""
        # Filter private/internal IP ranges
        private_ip_pattern = r'^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.)'
        if re.match(private_ip_pattern, ip_address):
            return {"Type": "Private / Internal Address"}

        try:
            url = f"http://ip-api.com/json/{ip_address}"
            response = requests.get(url, timeout=4)
            data = response.json()
            if data.get("status") == "success":
                return {
                    "Country": data.get("country", "Unknown"),
                    "Region": data.get("regionName", "Unknown"),
                    "City": data.get("city", "Unknown"),
                    "ISP": data.get("isp", "Unknown")
                }
            return {"Status": "GeoIP resolution failed"}
        except Exception:
            return {"Status": "API request timeout/error"}

    def check_authentication(self):
        """Analyze SPF and DKIM validation statuses."""
        auth_header = str(self.parsed_mail.headers.get("Authentication-Results", "")).lower()
        
        spf_status = "NOT FOUND"
        if "spf=pass" in auth_header:
            spf_status = "PASS"
        elif "spf=fail" in auth_header or "spf=softfail" in auth_header:
            spf_status = "FAIL / SOFTFAIL (Potential Spoofing)"

        dkim_status = "NOT FOUND"
        if "dkim=pass" in auth_header:
            dkim_status = "PASS"
        elif "dkim=fail" in auth_header:
            dkim_status = "FAIL (Message tampered)"

        return spf_status, dkim_status

    def extract_relay_ips(self):
        """Extract IPv4 addresses from Received headers."""
        received_headers = self.parsed_mail.headers.get("Received", [])
        if isinstance(received_headers, str):
            received_headers = [received_headers]

        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        extracted_ips = []

        for item in received_headers:
            header_str = item.get('hop', '') if isinstance(item, dict) else str(item)
            found = re.findall(ip_pattern, header_str)
            for ip in found:
                if ip not in extracted_ips:
                    extracted_ips.append(ip)

        return extracted_ips

    def generate_report(self):
        """Output structured forensic audit to console."""
        if not self.load_email():
            return

        print("\n" + "=" * 65)
        print("          DIGITAL FORENSICS: EMAIL HEADER ANALYSIS")
        print("=" * 65)

        # 1. Metadata Section
        print("\n[1] EMAIL METADATA")
        print(f" ├─ From   : {self.parsed_mail.from_}")
        print(f" ├─ To     : {self.parsed_mail.to}")
        print(f" ├─ Subject: {self.parsed_mail.subject}")
        print(f" └─ Date   : {self.parsed_mail.date}")

        # 2. Authentication Section
        spf, dkim = self.check_authentication()
        print("\n[2] AUTHENTICATION CHECKS")
        print(f" ├─ SPF Status  : {spf}")
        print(f" └─ DKIM Status : {dkim}")

        # 3. Routing & GeoIP Section
        ips = self.extract_relay_ips()
        print("\n[3] ROUTING HOPS & GEOIP ANALYSIS")
        if not ips:
            print(" └─ No relay IP addresses detected in Received headers.")
        else:
            for idx, ip in enumerate(ips, 1):
                print(f" Hop {idx} -> IP: {ip}")
                geo = self.get_geoip_data(ip)
                for k, v in geo.items():
                    print(f"    └─ {k}: {v}")
        print("\n" + "=" * 65 + "\n")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python main.py <sample_email.eml>")
    else:
        analyzer = EmailHeaderAnalyzer(sys.argv[1])
        analyzer.generate_report()