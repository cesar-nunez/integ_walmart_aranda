import http.client
import json
import sys, time, os
import gzip
from base64 import b64encode, b64decode 
from io import BytesIO

def login():
    conn = http.client.HTTPSConnection("developer.api.us.stg.walmart.com")
    payload = 'grant_type=client_credentials&client_id=4ad282df-7baf-4cbf-b828-70729156782b&client_secret=AJrBf_YP-QJwS_2xNWiuhRT4VksFMZhjSghUwxxmuM1AWbmVnFvwN1BYszuKmeBm7xLEZywIjU_wor43R-b5BIQ'
    headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
    'WM_CONSUMER.ID': '4ad282df-7baf-4cbf-b828-70729156782b',
    'client_secret': 'AJrBf_YP-QJwS_2xNWiuhRT4VksFMZhjSghUwxxmuM1AWbmVnFvwN1BYszuKmeBm7xLEZywIjU_wor43R-b5BIQ'
    }
    conn.request("POST", "/api-proxy/service/identity/oauth/v1/token", payload, headers)
    res = conn.getresponse()
    data = res.read()
    jsonString = data.decode("utf-8")
    jsonDic = json.loads(jsonString)
    return jsonDic

def main(argv):
    token = login().get("access_token")
    tokenFile = open("wmToken.txt","w",encoding="utf-8")
    tokenFile.write(token)
    tokenFile.close()

if __name__ == "__main__":
    main(sys.argv)