import time
import requests

API_KEY = "075bbaa56b55d9f1e202213d2590ebb336f8a79e5e1ceee8e37790c67bd64d51"


def check_virustotal(url):

    api_url = "https://www.virustotal.com/api/v3/urls"

    headers = {
        "x-apikey": API_KEY
    }

    # URL Submit
    response = requests.post(
        api_url,
        headers=headers,
        data={"url": url}
    )

    if response.status_code != 200:
        return "VirusTotal Error", {}

    analysis_id = response.json()["data"]["id"]
    time.sleep(3)

    # Analysis Result
    report = requests.get(
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
        headers=headers
    )

    if report.status_code != 200:
        return "Report Error", {}

    stats = report.json()["data"]["attributes"]["stats"]

    return "Success", stats