import socket
from urllib.parse import urlparse
import requests


def get_ip_info(url):
    try:
        domain = urlparse(url).netloc

        if domain.startswith("www."):
            domain = domain.replace("www.", "")

        ip = socket.gethostbyname(domain)

        response = requests.get(f"http://ip-api.com/json/{ip}")
        data = response.json()

        return {
            "ip": ip,
            "country": data.get("country", "-"),
            "city": data.get("city", "-"),
            "isp": data.get("isp", "-")
        }

    except Exception:

        return {
            "ip": "-",
            "country": "-",
            "city": "-",
            "isp": "-"
        }