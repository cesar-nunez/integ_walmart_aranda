from datetime import datetime
import http.client
import json
import sys, time, os
import argparse
import gzip
from base64 import b64encode, b64decode 
from io import BytesIO
from Cryptodome.PublicKey import RSA
from Cryptodome.Signature import PKCS1_v1_5
from Cryptodome.Hash import SHA256

def printError(msg=''):
  if msg != "":
    print(f'Error: {msg}')
  error_msg = f"""
    Usage:
    {sys.argv[0]} [private key file] [consumer ID] [Key version]

    Example: 
    {sys.argv[0]} private_key.key 4ad282df-7baf-4cbf-b828-70729156782b 1   

    """
  print(error_msg)
  sys.exit()

def sign_data(private_key, data):
    key = open(private_key, "r").read()
    #print(key)
    rsakey = RSA.importKey(key)
    signer = PKCS1_v1_5.new(rsakey)
    digest = SHA256.new()
    digest.update(data.encode('utf-8'))
    sign = signer.sign(digest)
    return b64encode(sign)

def getSignature(pkey,consumer,kversion):
    global logData
    global hostname
    try:
        privateKey = pkey
        consumedId = consumer
        keyVersion = kversion
    except:
        printError()
    if not os.path.exists(privateKey):
        printError("Private key file cannot be found.")
    epoch_time = int(time.time()*1000)
    data = consumedId + '\n' + str(epoch_time) + '\n' + str(keyVersion) + '\n'
    timestamp = epoch_time
    signature = sign_data(privateKey, data).decode()
    signDic = {
        "timestamp": timestamp,
        "signature": signature
    }
    return signDic

def getSysId(token,timestamp,signature,wmNumber):
    conn = http.client.HTTPSConnection("developer.api.us.stg.walmart.com")
    payload = ''
    while True:
        try:
            tkfile = open("wmToken.txt","r",encoding="utf-8")
            token = tkfile.readlines()[0]
            tkfile.close()
            headers = {
            'WM_CONSUMER.ID': '4ad282df-7baf-4cbf-b828-70729156782b',
            'WM_SUBSCRIPTION_ENV': 'stg-curplan',
            'OAUTHTOKEN': 'Bearer '+token,
            'Content-Type': 'application/json',
            'WM_SEC.AUTH_SIGNATURE': signature,
            'WM_SVC.NAME': 'SERVICEMANAGEMENT-INCIDENT',
            'WM_SEC.KEY_VERSION': '1',
            'WM_CONSUMER.INTIMESTAMP': timestamp,
            'Authorization': 'Basic c3Zjc25faW5jX3NvbmRhX25mYWJyaWNfbm9jXzAxOlNPTkRBX05PQ0ZfMjAyNmFA',
            'Cookie': 'glide_user_route=glide.0b931bf68bfc982c747a4496d7114c44'
            }
            conn.request("GET", "/api-proxy/service/SERVICEMANAGEMENT/INCIDENT/v1/api/wms/incident/"+str(wmNumber), payload, headers)
            res = conn.getresponse()
            data = res.read()
            jsonString = data.decode("utf-8")
            jsonDic = json.loads(jsonString)
            break
        except:
            buf = BytesIO(data)
            with gzip.GzipFile(fileobj=buf) as gzipped_file:
                content = gzipped_file.read().decode('utf-8')
                print(content)
            print("Error de codificación. Reintentando llamada...")
    return jsonDic
    

def upStatus(token,timestamp,signature,idTicketWm,end_table,solucion,asignado):
    conn = http.client.HTTPSConnection("developer.api.us.stg.walmart.com")
    
    payload = json.dumps({
    "assigned_to":asignado,
    "work_notes": "Cambio de estado"
    })
    if end_table == "resolve":
        payload = json.dumps({
        "close_code": "Solved",
        "u_resolution_type": "Automation",
        "status_note": solucion,
        "cause_code":"None",
        "comments":solucion,
        "resolution_notes":solucion
        })
    elif end_table == "hold":
        payload = json.dumps({"hold_reason":"8","status_note":"hold incident"})
    elif end_table == "resume":
        payload = json.dumps({"status_note":"resume incident"})
    print(payload)
    while True:
        try:
            headers = {
            'WM_CONSUMER.ID': '4ad282df-7baf-4cbf-b828-70729156782b',
            'WM_SUBSCRIPTION_ENV': 'stg-curplan',
            'OAUTHTOKEN': 'Bearer '+token,
            'WM_CONSUMER.INTIMESTAMP': timestamp,
            'WM_SEC.KEY_VERSION': '1',
            'WM_SEC.AUTH_SIGNATURE': signature,
            'WM_SVC.NAME': 'SERVICEMANAGEMENT-INCIDENT',
            'Content-Type': 'application/json',
            'Authorization': 'Basic c3Zjc25faW5jX3NvbmRhX25mYWJyaWNfbm9jXzAxOlNPTkRBX05PQ0ZfMjAyNmFA',
            'Cookie': 'BIGipServerpool_walmartglobalcertworker=d66739617ca2dd371d6bab5ced6bd7c5; JSESSIONID=170C9C199838DE0DD44B0C0EB49FDF5F; TS01636b19=0177fa607d7452252dfec11772292522b1a192c31f922462fc2c3e1dde73e530cee6e0555c2ae3c921399b86e7682007daa3c545fc; glide_node_id_for_js=a2b82641c7b3ecd66bf09a14b6d455de73d67cbe60fc3fbc8cc5b62a6afc6193; glide_session_store=72A876262BF67ED01CB5FEB50391BF15; glide_user_activity=U0N2M18xOm5RZFJLZE5remFEZ21lOWhTbWNUSmVXMXNnZFNTSjQvcWJtY0g5MS9obk09OmptVWM5ZzVDT0xiTDlWQmZIMXJib3ZyWnFDSEgraUl4QTdWOWUyZjJndG89; glide_user_route=glide.0b931bf68bfc982c747a4496d7114c44'
            }
            conn.request("POST", "/api-proxy/service/SERVICEMANAGEMENT/INCIDENT/v1/api/wms/incident/"+end_table+"/"+idTicketWm, payload, headers)
            res = conn.getresponse()
            data = res.read()
            jsonString = data.decode("utf-8")
            jsonDic = json.loads(jsonString)
            break
        except:
            buf = BytesIO(data)
            with gzip.GzipFile(fileobj=buf) as gzipped_file:
                content = gzipped_file.read().decode('utf-8')
                print(content)
            print("Error de codificación. Reintentando llamada...")
    print(jsonDic.get("result")[0].get("work_notes")+" "+str(jsonDic.get("result")[0].get("state")))

def writeLog(msg):
    log = open("wmIntegLog.txt","a",encoding="utf-8")
    now = datetime.now()
    dt_string = now.strftime("%d/%m/%Y %H:%M:%S")
    log.write(dt_string+" - "+msg+"\n")
    log.close()

def main(argv):
    #Variables
    pathScript = os.getcwd()
    writeLog(pathScript)

    parser = argparse.ArgumentParser(description="Cambiar de estado un caso de Service Now.")
    parser.add_argument("statusData", help="Archivo del cual se leerá la información del caso de SN.")
    args = parser.parse_args()

    tkfile = open("wmToken.txt","r",encoding="utf-8")
    token = tkfile.readlines()[0]
    tkfile.close()
    writeLog("Iniciando")
    print("Archivo de estado: "+args.statusData)
    writeLog("Archivo de estado: "+args.statusData)

    file = open(args.statusData,"r",encoding="utf-8")
    dataList = file.readlines()
    table = dataList[0].replace("\n", "")#INCIDENT
    wmNumber = dataList[1].replace("\n", "")
    end_table = dataList[2].replace("\n", "")#update, hold, resume o resolve
    logSolution = dataList[3].replace("\n", "")
    asignado = dataList[4].replace("\n", "")
    print(table+" "+str(wmNumber)+" "+asignado)
    file.close()
    
    sig_time = getSignature("private_key.key","4ad282df-7baf-4cbf-b828-70729156782b",1)
    timestamp = sig_time.get("timestamp")
    signature = sig_time.get("signature")
    print(timestamp)
    print(signature)
    
    jsonTicketWm = getSysId(token,timestamp,signature,wmNumber)
    idTicketWm = jsonTicketWm.get("result")[0].get("sys_id")
    currentState = jsonTicketWm.get("result")[0].get("state")
    if end_table == "update" and currentState == "Pending":
        end_table = "resume"
    print(idTicketWm)

    upStatus(token,timestamp,signature,idTicketWm,end_table,logSolution,asignado)

    writeLog("Listo")

if __name__ == "__main__":
    main(sys.argv)