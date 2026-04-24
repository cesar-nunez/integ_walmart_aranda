from datetime import datetime
import http.client
import sys, time, json, base64
import os
import pprint
import psycopg2
from base64 import b64encode, b64decode 
from Cryptodome.PublicKey import RSA
from Cryptodome.Signature import PKCS1_v1_5
from Cryptodome.Hash import SHA256

#
#Esta versión es un borrador para utilizar con lineas copiadas y pegadas directamente de la base de datos
#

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

def ejecuta_sql(QUERY):
    #########################################
    PG_HOST = "127.0.0.1"
    PG_PORT = "5432"
    PG_DB   = "postgres"
    PG_USER = "postgres"
    PG_PASS = "comicsans.026"

    sql_out = []
    #########################################
    try:
        sql_conn = psycopg2.connect(database=PG_DB, user=PG_USER, password=PG_PASS, host=PG_HOST, port=PG_PORT)
        sql_cur  = sql_conn.cursor()
        sql_cur.execute(QUERY)
        sql_afect = sql_cur.rowcount
        #print("1^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^")
        #print("     ["+QUERY+"]")
        #pprint.pprint(sql_cur)
        #print("2^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^")
        if(sql_afect == 1):
            try:
                sql_out.append(sql_cur.fetchone())
            except:
                sql_out.append(sql_cur)
            sql_conn.commit()
            sql_cur.close()
            sql_conn.close()
 
        elif(sql_afect >1):
            sql_rows = sql_cur.fetchall()
            pprint.pprint(sql_rows)
            for row in sql_rows:
                sql_out.append(row)
            sql_conn.commit()
            sql_cur.close()
            sql_conn.close()
 
        else:
            #print("   --- ERROR ---")
            sql_cur.close()
            sql_conn.close()
    except (Exception, psycopg2.Error) as str_error:
        return(False,sql_out)
    return(True,sql_out)

def getTicketInfo(conn,ticket,token):
    payload = ''
    headers = {
    'X-Authorization': 'Bearer '+token,
    'Cookie': 'ApplicationGatewayAffinity=f274af671946c9673ba97eb4a60b377d; ApplicationGatewayAffinityCORS=f274af671946c9673ba97eb4a60b377d; AuthCookie=CB8BFF5BFF7C770ABD58B5166ADAFDD3EEEBAB98DBC166979995ADD849FBA1EA917B02B1199B172FDECD2BC9034F526FE896421970713AD569DF3179761BEE98CAD5FC795A57EBC946DE8688A607C1ECE31D844AD81A5A5AC0B031671889DB6106E6F6CDC8B1424E4CF749E152295D75C009BFFD4480D8E989457C688523B6833E306946BC0EA72EFDCC6E8AFF213B2AAE69DD3CA388E2553C8803A2B94F5A63E90BAB5CC6B99CC24FC2376A66048D87CD931495B5910A0419164718C1D9F229100B5643665617BE78AD7BA18DFB231C1950AFD127672F40E1C744380B3C41BB8306EB26CD5BB98C24920B2B485ECC6D22B258A40359193080C228F670CD916DB21DEE370F352689113DDD9AED7107771D24312486967195494669AB0502561CE614D6ACC56A7A49CF30F87CCE5CD452260D13E81659B016C01B91A9F6AF96433A892A0868A7E2B9F877DFADCBBC0E7E'
    }
    reqURL = "/asmsapi/api/v9/item/"+str(ticket)
    conn.request("GET", reqURL, payload, headers)
    res = conn.getresponse()
    data = res.read()
    jsonString = data.decode("utf-8")
    jsonDic = json.loads(jsonString)
    return jsonDic

def getAdditionalFields(conn,token,id,itemType,model,stateId):
    payload = json.dumps({
        "id": id,
        "itemType": itemType,
        "modelId": model,
        "stateId": stateId,
        "consoleType": "specialist"
    })
    headers = {
    'X-Authorization': 'Bearer '+token,
    'Content-Type': 'application/json',
    'Cookie': 'ApplicationGatewayAffinity=f274af671946c9673ba97eb4a60b377d; ApplicationGatewayAffinityCORS=f274af671946c9673ba97eb4a60b377d; AuthCookie=79E28DD67C01108698FF55E5103355E545B5AF580719BAD87E77C9E8E0D1A206C89735D82511413C3407A80DAB4EC3C0972C964F5D57CAB2F3ADF9C6B1CCF02ED7867FF7AF2431DCB9ABD3A3571EF543059CC49FB104502837E1105757746B3611B737A79B1F2E8684D4522F6223680BB59694F642E1B4DA14E320541D098A40D88491B0980AE1EB40A2D855859005F86D110F1575EDF3063707CC5E0A391C6076565FBBDAE393AB79291713DF6A649F5B4B657A656ABABC0F0E81DDEA9A5593FEF664A2DAEB862D317649BC55AA74F12189D2A9ECA249FA9CD900610FEA212482ADDDECEA886C4D9B67ED39959E6C10C715D0CDB0E12263B201B24ED62FA9C0F13A025CF08A51504915074952E54501516739AE0EDA7E53C00AEA8856D7D7380CA35898CC08665A77AB8A9B44E05190F2C6CDB38A5AE54732A7D29339863381E100AFA1D020C9D67C46F006D2AA9308'
    }
    conn.request("POST", "/asmsapi/api/v9/item/additionalfields", payload, headers)
    res = conn.getresponse()
    data = res.read()
    jsonString = data.decode("utf-8")
    jsonDic = json.loads(jsonString)
    return jsonDic

def creacionAranda(conn,token,description,titulo,idExterno):
    payload = json.dumps({
        "categoryId": 109781,
        "consoleType": "Specialist",
        "customerId": 2527,
        "description": description,
        "groupId": 8707,
        "itemType": 1,
        "impactId": 13,
        "modelId": 2040,
        "projectId": 1007,
        "registryTypeId": 19,
        "registryTypeName": "Integración",
        "responsibleId": 8501,
        "serviceId": 7537,
        "stateId": 31804,
        "subject": titulo,
        "urgencyId": 18,
        "listAdditionalField": [
            {
            "boolValue": None,
            "builtinId": None,
            "catalogId": None,
            "dataSourceId": None,
            "dateValue": None,
            "description": "Reporte Cliente",
            "enable": False,
            "fieldId": 49080,
            "fieldType": 1,
            "fieldTypeName": "ShortText",
            "floatValue": None,
            "hasDependencies": False,
            "identifier": "ReporteCliente",
            "inputStream": None,
            "intValue": None,
            "itemId": 8168842,
            "length": None,
            "listDependencies": None,
            "mandatory": False,
            "name": "Reporte Cliente",
            "order": 2,
            "projectId": None,
            "restrictLevel": False,
            "stringValue": idExterno,
            "type": 1,
            "url": None,
            "visible": True,
            "visibleIfDependent": True
            }
        ],
        "authorId": 349801,
        "tempItemId": -1
    })
    headers = {
    'X-Authorization': 'Bearer '+token,
    'Content-Type': 'application/json'
    }
    conn.request("POST", "/asmsapi/api/v9/item/", payload, headers)
    res = conn.getresponse()
    data = res.read()
    jsonString = data.decode("utf-8")
    print(jsonString)
    jsonDic = json.loads(jsonString)
    #devolver JSON de creación
    return jsonDic.get("id")

def updateCorrelationWm(token,timestamp,signature,idTicketWm,ticketSonda):
    conn = http.client.HTTPSConnection("developer.api.us.stg.walmart.com")
    payload = json.dumps({
    "correlation_id": ticketSonda
    })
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
    conn.request("POST", "/api-proxy/service/SERVICEMANAGEMENT/INCIDENT/v1/api/wms/incident/update/"+idTicketWm, payload, headers)
    res = conn.getresponse()
    data = res.read()
    while True:
        try:
            jsonString = data.decode("utf-8")
            break
        except:
            print("Error de codificación unicode")
    return jsonString

def cambiaEstado(conn,token,ticketAranda,ticketDic):
    payload = json.dumps({
        "categoryId": ticketDic.get("categoryId"),
        "commentary":  ticketDic.get("commentary"),
        "consoleType": "specialist",
        "customerId":  ticketDic.get("customerId"),
        "description":  ticketDic.get("description"),
        "itemType":  ticketDic.get("itemType"),
        "itemVersion":  ticketDic.get("itemVersion"),
        "modelId":  ticketDic.get("modelId"),
        "registryTypeId":  ticketDic.get("registryTypeId"),
        "responsibleId": ticketDic.get("responsibleId"),
        "serviceId":  ticketDic.get("serviceId"),
        "stateId":  ticketDic.get("stateId"),
        "subject":  ticketDic.get("subject"),
        "listAdditionalField": ticketDic.get("listAdditionalField")
    })
    headers = {
    'X-Authorization': 'Bearer '+token,
    'Content-Type': 'application/json',
    'Cookie': 'ApplicationGatewayAffinity=f274af671946c9673ba97eb4a60b377d; ApplicationGatewayAffinityCORS=f274af671946c9673ba97eb4a60b377d; AuthCookie=CB8BFF5BFF7C770ABD58B5166ADAFDD3EEEBAB98DBC166979995ADD849FBA1EA917B02B1199B172FDECD2BC9034F526FE896421970713AD569DF3179761BEE98CAD5FC795A57EBC946DE8688A607C1ECE31D844AD81A5A5AC0B031671889DB6106E6F6CDC8B1424E4CF749E152295D75C009BFFD4480D8E989457C688523B6833E306946BC0EA72EFDCC6E8AFF213B2AAE69DD3CA388E2553C8803A2B94F5A63E90BAB5CC6B99CC24FC2376A66048D87CD931495B5910A0419164718C1D9F229100B5643665617BE78AD7BA18DFB231C1950AFD127672F40E1C744380B3C41BB8306EB26CD5BB98C24920B2B485ECC6D22B258A40359193080C228F670CD916DB21DEE370F352689113DDD9AED7107771D24312486967195494669AB0502561CE614D6ACC56A7A49CF30F87CCE5CD452260D13E81659B016C01B91A9F6AF96433A892A0868A7E2B9F877DFADCBBC0E7E'
    }
    reqURL = "/asmsapi/api/v9/item/"+str(ticketAranda)
    #print(reqURL+",\n"+payload)
    conn.request("PUT", reqURL, payload, headers)
    res = conn.getresponse()
    data = res.read()
    jsonRes = data.decode("utf-8")
    print("Estado modificado:\n"+jsonRes)

def comentarioAranda(conn,token,ticketAranda,noteDic):
    payload = json.dumps({
    "description": noteDic.get("itemType"),
    "itemType": noteDic.get("itemType"),
    "visible": True
    })
    headers = {
    'X-Authorization': 'Bearer '+token,
    'Content-Type': 'application/json',
    'Cookie': 'AuthCookieASMS=8E47516A9F6C225DE478688B4D9508F694DCBC1AA24E5BD3051B967642F4E4AFA029F9B48EF05C8CFAA1916AEDEB8E80C7BCDC05EEE3DD1C297350214A0B73B90090FF82249A2798D0988D23FFBDC18E540596977EC9635FE53D8DA842E8E75397A28C239A062A5E9AA0CDDC54F576E68EE87A498B71B97F5A5E2B40DFEF29EB3D1541BF96863FF0D30D664E45546E80A9AB22B5C20C28C16C83EC3A07EDC28E247D7E51A714B8AD04894D5524F6C4BF1495B4E181D34D15E95B8A99DF4414FD38B34FE4B3775570BC07BC2501F9C32A3D730579D239BFB6BBC197169BCFD2A2D7489CD542F2684D4CCC0D5112482ED30056E6F1938BD4A39A4CED1115DDA0E5A9E8E8B50099758A2B986D389FD6A853D9B80D51264DF22350035583697E0DBDE5E74E49E8496F1EDE267EB8B36AD684DAF7BE6804D1DB1EB6732352899F0361'
    }
    conn.request("POST", "/asmsapi/api/v9/item/"+ticketAranda+"/note", payload, headers)
    res = conn.getresponse()
    data = res.read()
    print(data.decode("utf-8"))

def writeLog(msg,logName):
    log = open(logName,"a",encoding="utf-8")
    now = datetime.now()
    dt_string = now.strftime("%d/%m/%Y %H:%M:%S")
    log.write(dt_string+" - "+msg)
    log.close()

def main():
    #--Inicio--
    #Conexión de la API Rest de Aranda
    conn = http.client.HTTPSConnection("itsm.sonda.com")
    #Ubicación en carpeta del script
    pathScript = os.getcwd()
    print(pathScript)
    #Fecha y hora de ejecución del programa
    #logName = "wm_master_log.txt"
    tokenFile = open("tokenSonda.txt","r",encoding="utf-8")
    tokenSonda = tokenFile.readline().replace("\n","")
    tokenFile.close()
    
    #Pendiente: Obtención de token Walmart
    tokenWm = "eyJraWQiOiI5ZWMyNTJiZi1hYjliLTQ0ODktYTZkNi1kNjhkNTRhYzdmYzkiLCJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiZGlyIn0..P-MSeet7X6VaLt9Q.hfMCZSC0UAf1kE5-ZMbRjzcEEakTRJcp0NM6QBJVHxYVHU0mbg35wKJKknKQ_GTDHPgw-ULvuFeNjS7MJYukLUBbAn6DK9fNemWi-cGsN0f0NEdyZ51S0nSj27tc6nj6I2onrjjYp6J7SeF6B4iSqAxUP1uWMZtElJ2Zz00QV6wF_G5OvHC7gg9dxs2kM2IUisp-zQ0C4K9-TGGQEK2InKWInptuIsJCt5z6H5e2YwfGbVkRLDBsiDx5DfqwN_WH1v96qmnDOnrnuqOLxWtqDFYUuAEQv0xeuL4_EinoC1fpsbALKvNFEXWx5IsPQcKEmibP4JhJry0vIouR4xylk6UHE9qrnrV24D2HkyrW5FeDH4RDCI0Xawi0ZVNNtk3xBV53E-0empwKU4_sP_phkPDMQGkZJD33TK5CGN3xBoX43nO1c89guGKKSRT3W4TAcfdTNn8dgxhUU2Y-_t8Ql7HV2yX71RMKiifG1EI_7daHyC1gKpicXzDTgh5wDZJm22GnUiexvVaMAsRjFIMahfM8CtcSVsClQzI-Fcba6ClLnvdD5vTh28XctLX1t8i5VPR8TxVEDW5gwMfItB0JUgc2ElSx5IU1F7FKZx4TtWeF3bVaakvV0VHjHNKU_4-ROUi-mrnmGwGtDmjKZN_RTpPB-ROl2nuPbvGzm-KgfshuEPFF-1eV7Mj_43HstEDUT8kGRa0466kegJFzryno8HfU0-duecSV1Io2z8naMLDxA9VNPOOMu4745G0FBHzq-pvrwlCAjB76qTHAfNxJsglnlI3qvgHUAyFv2SuwXbtxs0ZrdUVqzkrJgz-WN4NS-swQYrYk3JdVktwlNA2rF0mdUymqeaA1eoDWel13g-c-Vl2n_CGj_BZ6TIy3CIwfoR4a-IYxXLscbPs.9m8YLbLasqZ0-29BmV_Bew"

    #str_sql = "SELECT wmt.wm_id,wmt.wm_sys_id, wmt.wm_sys_mod_count, wmt.wm_number, wmt.wm_state, wmt.id_status, wmt.wm_state_display_value, wmt.wm_sys_updated_on, convert_from(decode(wmt.wm_work_notes, 'base64'), 'UTF8') as work_notes, wmt.wm_assigned_to_display_value, wmt.wm_assignment_group_display_value, wmt.wm_description, tar.data_input,convert_from(decode(tar.data_input, 'base64'), 'UTF8') AS json_input FROM public.wm_tarea wmt inner join public.tarea tar on wmt.id_task = tar.id_task where wmt.id_status = 10 order by wmt.wm_sys_updated_on desc"
    #estado, filas = ejecuta_sql(str_sql)

    #for i in filas:
    wmEncoded = "eyJzeXNfaWQiOiJkNDM0YWNhYzkzMTRjMzEwZTFlYmYwYWFhOTAzZDZjZiIsInByb21vdGVkX2J5IjpudWxsLCJwcm9tb3RlZF9ieV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJwYXJlbnQiOm51bGwsInBhcmVudF9kaXNwbGF5X3ZhbHVlIjpudWxsLCJjYXVzZWRfYnkiOm51bGwsImNhdXNlZF9ieV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ3YXRjaF9saXN0IjpudWxsLCJ3YXRjaF9saXN0X2Rpc3BsYXlfdmFsdWUiOm51bGwsInVfY2xvc3VyZV9jb2RlIjpudWxsLCJ1X2Nsb3N1cmVfY29kZV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ4X2F0dDJfYXR0X2Vib25kX2Vib25kZWQiOiIwIiwidXBvbl9yZWplY3QiOiJjYW5jZWwiLCJ1cG9uX3JlamVjdF9kaXNwbGF5X3ZhbHVlIjoiQ2FuY2VsIGFsbCBmdXR1cmUgVGFza3MiLCJzeXNfdXBkYXRlZF9vbiI6IjIwMjYtMDQtMTMgMTU6MjY6NDAiLCJvcmlnaW5fdGFibGUiOm51bGwsInVfaXNzdWVfc3RhcnQiOiIiLCJhcHByb3ZhbF9oaXN0b3J5IjpudWxsLCJza2lsbHMiOm51bGwsInNraWxsc19kaXNwbGF5X3ZhbHVlIjpudWxsLCJwcm9wb3NlZF9ieSI6bnVsbCwicHJvcG9zZWRfYnlfZGlzcGxheV92YWx1ZSI6bnVsbCwibnVtYmVyIjoiSU5DNTIzODQ3MTYiLCJ1X3JlbGF0ZWRfaW5jaWRlbnRzIjoiMCIsInVfc3VwcHJlc3NfYWxlcnQiOiIwIiwibGVzc29uc19sZWFybmVkIjpudWxsLCJzdGF0ZSI6IjIiLCJzdGF0ZV9kaXNwbGF5X3ZhbHVlIjoiV29yayBpbiBQcm9ncmVzcyIsInN5c19jcmVhdGVkX2J5Ijoidm41OHRubCIsImtub3dsZWRnZSI6IjAiLCJvcmRlciI6bnVsbCwidV9mdW5jdGlvbl9sYXN0X3dvcmtlZCI6IiIsInVfd29ya2Fyb3VuZF9wcm92aWRlZF9kdG0iOiIiLCJ1X3VzZXJfdXBkYXRlZCI6IjIwMjYtMDQtMTMgMTU6MjY6NDAiLCJ1X3dvcmthcm91bmRfcHJvdmlkZWRfaW5kIjoiMCIsImRlbGl2ZXJ5X3BsYW4iOm51bGwsImRlbGl2ZXJ5X3BsYW5fZGlzcGxheV92YWx1ZSI6bnVsbCwiY21kYl9jaSI6bnVsbCwiY21kYl9jaV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJjbWRiX2NpX2J1c2luZXNzX2FwcCI6bnVsbCwiY21kYl9jaV9idXNpbmVzc19hcHBfZGlzcGxheV92YWx1ZSI6bnVsbCwidV9tYWpvcl9pbmNpZGVudF9jb21wbGV0aW9uX3RpbWUiOiIiLCJpbXBhY3QiOiI0IiwiaW1wYWN0X2Rpc3BsYXlfdmFsdWUiOiI0IC0gTWlub3IiLCJjb250cmFjdCI6bnVsbCwiY29udHJhY3RfZGlzcGxheV92YWx1ZSI6bnVsbCwidV9vbl9iZWhhbGZfb2YiOm51bGwsInVfb25fYmVoYWxmX29mX2Rpc3BsYXlfdmFsdWUiOm51bGwsImFjdGl2ZSI6IjEiLCJ3b3JrX25vdGVzX2xpc3QiOm51bGwsIndvcmtfbm90ZXNfbGlzdF9kaXNwbGF5X3ZhbHVlIjpudWxsLCJzbl9ocl9sZV9hY3Rpdml0eSI6bnVsbCwic25faHJfbGVfYWN0aXZpdHlfZGlzcGxheV92YWx1ZSI6bnVsbCwicHJpb3JpdHkiOiI1IiwicHJpb3JpdHlfZGlzcGxheV92YWx1ZSI6IjUgLSBWZXJ5IExvdyIsInN5c19kb21haW5fcGF0aCI6Ii8iLCJyZWplY3Rpb25fZ290byI6bnVsbCwicmVqZWN0aW9uX2dvdG9fZGlzcGxheV92YWx1ZSI6bnVsbCwidV9yZWNvcmRfcHJvZHVjZXIiOm51bGwsInVfcmVjb3JkX3Byb2R1Y2VyX2Rpc3BsYXlfdmFsdWUiOm51bGwsImdyb3VwX2xpc3QiOm51bGwsImdyb3VwX2xpc3RfZGlzcGxheV92YWx1ZSI6bnVsbCwiYnVzaW5lc3NfZHVyYXRpb24iOiIiLCJ1X3N0ZXBzX3RvX3JlcGxpY2F0ZSI6bnVsbCwiYXBwcm92YWxfc2V0IjoiIiwid2ZfYWN0aXZpdHkiOm51bGwsIndmX2FjdGl2aXR5X2Rpc3BsYXlfdmFsdWUiOm51bGwsIm1ham9yX2luY2lkZW50X3N0YXRlIjpudWxsLCJtYWpvcl9pbmNpZGVudF9zdGF0ZV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1bml2ZXJzYWxfcmVxdWVzdCI6bnVsbCwidW5pdmVyc2FsX3JlcXVlc3RfZGlzcGxheV92YWx1ZSI6bnVsbCwic2hvcnRfZGVzY3JpcHRpb24iOiJwcnVlYmEgc29uZGEgMTMwNCIsInVfc2VydmljZV9sZXZlbCI6bnVsbCwidV9zZXJ2aWNlX2xldmVsX2Rpc3BsYXlfdmFsdWUiOm51bGwsImNvcnJlbGF0aW9uX2Rpc3BsYXkiOm51bGwsImRlbGl2ZXJ5X3Rhc2siOm51bGwsImRlbGl2ZXJ5X3Rhc2tfZGlzcGxheV92YWx1ZSI6bnVsbCwid29ya19zdGFydCI6IiIsInRyaWdnZXJfcnVsZSI6bnVsbCwidHJpZ2dlcl9ydWxlX2Rpc3BsYXlfdmFsdWUiOm51bGwsInVfdGltZV90b19taXRpZ2F0ZSI6IiIsImFkZGl0aW9uYWxfYXNzaWduZWVfbGlzdCI6bnVsbCwiYWRkaXRpb25hbF9hc3NpZ25lZV9saXN0X2Rpc3BsYXlfdmFsdWUiOm51bGwsInVfd29ya2Fyb3VuZCI6bnVsbCwidV9vcGVuZWRfZnJvbSI6bnVsbCwidV9vcGVuZWRfZnJvbV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1X3NlcnZpY2VfcmVzdG9yZWRfcmVhc29uIjpudWxsLCJ1X3NlcnZpY2VfcmVzdG9yZWRfcmVhc29uX2Rpc3BsYXlfdmFsdWUiOm51bGwsInVfaG93X2RldGVjdGVkIjpudWxsLCJ1X2hvd19kZXRlY3RlZF9kaXNwbGF5X3ZhbHVlIjpudWxsLCJub3RpZnkiOiIxIiwibm90aWZ5X2Rpc3BsYXlfdmFsdWUiOiJEbyBOb3QgTm90aWZ5Iiwic2VydmljZV9vZmZlcmluZyI6bnVsbCwic2VydmljZV9vZmZlcmluZ19kaXNwbGF5X3ZhbHVlIjpudWxsLCJzeXNfY2xhc3NfbmFtZSI6ImluY2lkZW50Iiwic3lzX2NsYXNzX25hbWVfZGlzcGxheV92YWx1ZSI6IkluY2lkZW50IiwiZm9sbG93X3VwIjoiIiwiY2xvc2VkX2J5IjpudWxsLCJjbG9zZWRfYnlfZGlzcGxheV92YWx1ZSI6bnVsbCwicGFyZW50X2luY2lkZW50IjpudWxsLCJwYXJlbnRfaW5jaWRlbnRfZGlzcGxheV92YWx1ZSI6bnVsbCwicmVvcGVuZWRfYnkiOm51bGwsInJlb3BlbmVkX2J5X2Rpc3BsYXlfdmFsdWUiOm51bGwsInVfcnB0X3R0ciI6IiIsInVfcnB0X3R0ZSI6IiIsInVfcnB0X3R0ZCI6IiIsInJlYXNzaWdubWVudF9jb3VudCI6IjAiLCJ1X3Bvc3NpYmxlX3Jvb3RfY2F1c2UiOm51bGwsImFzc2lnbmVkX3RvIjoiYTgzYjhmNmM5NzY4NmExYzJiNzBiODkwZjA1M2FmYTIiLCJhc3NpZ25lZF90b19kaXNwbGF5X3ZhbHVlIjoiTUFVUklDSU8gSklNRU5FWiAtIFZlbmRvciAodm41OHRubCkiLCJ2YXJpYWJsZXMiOm51bGwsInVfcmVzb2x1dGlvbl90eXBlIjpudWxsLCJ1X3Jlc29sdXRpb25fdHlwZV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1X3JlY29udmVuZV9zdGFydCI6IiIsInNsYV9kdWUiOiIiLCJjb21tZW50c19hbmRfd29ya19ub3RlcyI6IiIsInVfcmVxdWVzdGVkX2l0ZW0iOm51bGwsInVfcmVxdWVzdGVkX2l0ZW1fZGlzcGxheV92YWx1ZSI6bnVsbCwieF9hdHQyX2F0dF9lYm9uZF9zZXJ2aWNlX2NhdGVnb3J5IjpudWxsLCJlc2NhbGF0aW9uIjoiMCIsImVzY2FsYXRpb25fZGlzcGxheV92YWx1ZSI6Ik5vcm1hbCIsInVwb25fYXBwcm92YWwiOiJwcm9jZWVkIiwidXBvbl9hcHByb3ZhbF9kaXNwbGF5X3ZhbHVlIjoiUHJvY2VlZCB0byBOZXh0IFRhc2siLCJ1X3NlcnZpY2VfcmVzdG9yZWRfYWN0aW9uIjpudWxsLCJ0aW1lbGluZSI6bnVsbCwiY29ycmVsYXRpb25faWQiOm51bGwsInVfdGFza19jb3N0IjoiMCIsInVfa25vd2xlZGdlX2lkIjpudWxsLCJ1X2tub3dsZWRnZV9pZF9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1X2V4dF9zdXBwbGllciI6bnVsbCwidV9leHRfc3VwcGxpZXJfZGlzcGxheV92YWx1ZSI6bnVsbCwidV9jb25mZXJlbmNlX2luZm8iOm51bGwsInVfc2NoZWR1bGUiOm51bGwsInVfc2NoZWR1bGVfZGlzcGxheV92YWx1ZSI6bnVsbCwidV9jdXN0b21lciI6ImE4M2I4ZjZjOTc2ODZhMWMyYjcwYjg5MGYwNTNhZmEyIiwidV9jdXN0b21lcl9kaXNwbGF5X3ZhbHVlIjoiTUFVUklDSU8gSklNRU5FWiAtIFZlbmRvciAodm41OHRubCkiLCJtYWRlX3NsYSI6IjEiLCJ1X2NyZWF0ZV9rYl9hcnRpY2xlIjoiTm8iLCJ1X2NyZWF0ZV9rYl9hcnRpY2xlX2Rpc3BsYXlfdmFsdWUiOiJObyIsInVfY29uZmlkZW50aWFsIjoiMCIsInByb21vdGVkX29uIjoiIiwidV9tYWpvcl9pbmNpZGVudCI6bnVsbCwidV9tYWpvcl9pbmNpZGVudF9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1X2NhbGxiYWNrX2luZm8iOm51bGwsInVfY2lfY2xhc3NfbmFtZSI6ImNtZGJfY2lfZmlyZXdhbGxfZGV2aWNlX2Npc2NvIiwidV9jaV9jbGFzc19uYW1lX2Rpc3BsYXlfdmFsdWUiOiJDaXNjbyBGaXJld2FsbCBEZXZpY2UiLCJzbl9lc2lnbl9kb2N1bWVudCI6bnVsbCwic25fZXNpZ25fZG9jdW1lbnRfZGlzcGxheV92YWx1ZSI6bnVsbCwiY2hpbGRfaW5jaWRlbnRzIjoiMCIsImhvbGRfcmVhc29uIjpudWxsLCJob2xkX3JlYXNvbl9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ0YXNrX2VmZmVjdGl2ZV9udW1iZXIiOiJJTkM1MjM4NDcxNiIsInVfbWlfY2FuZGlkYXRlX2ZsYWciOiIwIiwidV90aW1lX3Jlc29sdXRpb25fdGVhbV9hc3NlbWJsZWQiOiIiLCJ1X2J1c2luZXNzX3NpZ25fb2ZmX3BvYyI6bnVsbCwidV9idXNpbmVzc19zaWduX29mZl9wb2NfZGlzcGxheV92YWx1ZSI6bnVsbCwidV9taXRpZ2F0aW9uX3RpbWUiOiIiLCJyZXNvbHZlZF9ieSI6bnVsbCwicmVzb2x2ZWRfYnlfZGlzcGxheV92YWx1ZSI6bnVsbCwidV90aW1lX3RvX2FsZXJ0IjoiIiwic3lzX3VwZGF0ZWRfYnkiOiJ2bjU4dG5sIiwidXNlcl9pbnB1dCI6IiIsIm9wZW5lZF9ieSI6ImE4M2I4ZjZjOTc2ODZhMWMyYjcwYjg5MGYwNTNhZmEyIiwib3BlbmVkX2J5X2Rpc3BsYXlfdmFsdWUiOiJNQVVSSUNJTyBKSU1FTkVaIC0gVmVuZG9yICh2bjU4dG5sKSIsInN5c19jcmVhdGVkX29uIjoiMjAyNi0wNC0xMyAxNToyNjo0MCIsInN5c19kb21haW4iOiJnbG9iYWwiLCJzeXNfZG9tYWluX2Rpc3BsYXlfdmFsdWUiOiJnbG9iYWwiLCJwcm9wb3NlZF9vbiI6IiIsImFjdGlvbnNfdGFrZW4iOm51bGwsInVfc2VyaWFsX251bWJlciI6bnVsbCwicm91dGVfcmVhc29uIjpudWxsLCJyb3V0ZV9yZWFzb25fZGlzcGxheV92YWx1ZSI6bnVsbCwiY2FsZW5kYXJfc3RjIjpudWxsLCJ1X21pbV9ub3RlcyI6bnVsbCwidV90aW1lX3RvX2VuZ2FnZSI6IiIsImNsb3NlZF9hdCI6IiIsInVfbWlfbWFuYWdlcl9ncm91cCI6bnVsbCwidV9taV9tYW5hZ2VyX2dyb3VwX2Rpc3BsYXlfdmFsdWUiOm51bGwsInVfcGVuZGluZ19yZWFzb24iOm51bGwsInVfcGVuZGluZ19yZWFzb25fZGlzcGxheV92YWx1ZSI6bnVsbCwidV9taV9tYW5hZ2VyIjpudWxsLCJ1X21pX21hbmFnZXJfZGlzcGxheV92YWx1ZSI6bnVsbCwiYnVzaW5lc3Nfc2VydmljZSI6bnVsbCwiYnVzaW5lc3Nfc2VydmljZV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJidXNpbmVzc19pbXBhY3QiOm51bGwsInJmYyI6bnVsbCwicmZjX2Rpc3BsYXlfdmFsdWUiOm51bGwsInRpbWVfd29ya2VkIjoiIiwiZXhwZWN0ZWRfc3RhcnQiOiIiLCJ1X2V4dF9zdXBwbGllcl9ybHRkIjoiMCIsIm9wZW5lZF9hdCI6IjIwMjYtMDQtMTMgMTU6MjM6MDQiLCJ1X2NvcnBvcmF0ZV9pbXBhY3RpbmdfaW5jaWRlbnQiOiIwIiwidV90aW1lX3RvX2NyZWF0ZSI6IiIsIndvcmtfZW5kIjoiIiwicmVzb2x2ZWRfYXQiOiIiLCJyZW9wZW5lZF90aW1lIjoiIiwiY2FsbGVyX2lkIjoiYTgzYjhmNmM5NzY4NmExYzJiNzBiODkwZjA1M2FmYTIiLCJjYWxsZXJfaWRfZGlzcGxheV92YWx1ZSI6Ik1BVVJJQ0lPIEpJTUVORVogLSBWZW5kb3IgKHZuNTh0bmwpIiwidV90aW1lem9uZSI6bnVsbCwidV90aW1lem9uZV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1X21pX2NhbmRpZGF0ZV9kdG0iOiIiLCJ1X2xhc3RfaW5ib3VuZCI6IiIsInN1YmNhdGVnb3J5IjpudWxsLCJzdWJjYXRlZ29yeV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ3b3JrX25vdGVzIjoiMjAyNi0wNC0xMyAxNToyNjo0MCAtIHZuNTh0bmwgKHdvcmtfbm90ZXMpXG50ZXN0XG5cbiIsInVfc2VydmljZV9yZXN0b3JlZF90aW1lIjoiIiwidV9hZmZlY3RlZF9hcHBsaWNhdGlvbiI6bnVsbCwidV9hZmZlY3RlZF9hcHBsaWNhdGlvbl9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1X2RlcGFydG1lbnQiOm51bGwsInVfZGVwYXJ0bWVudF9kaXNwbGF5X3ZhbHVlIjpudWxsLCJjbG9zZV9jb2RlIjpudWxsLCJjbG9zZV9jb2RlX2Rpc3BsYXlfdmFsdWUiOm51bGwsImFzc2lnbm1lbnRfZ3JvdXAiOiI1NDE1ZTA2NmMzNDkwYTU0ZGU2YjNmZmIwNTAxMzFmYSIsImFzc2lnbm1lbnRfZ3JvdXBfZGlzcGxheV92YWx1ZSI6Ik1YIC0gVEkgLSBTT05EQSAtIE5GQUJSSUMiLCJidXNpbmVzc19zdGMiOm51bGwsImNhdXNlIjpudWxsLCJkZXNjcmlwdGlvbiI6bnVsbCwib3JpZ2luX2lkIjpudWxsLCJjYWxlbmRhcl9kdXJhdGlvbiI6IiIsImNsb3NlX25vdGVzIjpudWxsLCJ1X3JlY29udmVuZV9yZXF1ZXN0ZWQiOiIwIiwic25fZXNpZ25fZXNpZ25hdHVyZV9jb25maWd1cmF0aW9uIjpudWxsLCJzbl9lc2lnbl9lc2lnbmF0dXJlX2NvbmZpZ3VyYXRpb25fZGlzcGxheV92YWx1ZSI6bnVsbCwiY29udGFjdF90eXBlIjoibW9uaXRvcmluZyIsImNvbnRhY3RfdHlwZV9kaXNwbGF5X3ZhbHVlIjoiTW9uaXRvcmluZyIsImluY2lkZW50X3N0YXRlIjoiMiIsImluY2lkZW50X3N0YXRlX2Rpc3BsYXlfdmFsdWUiOiJXb3JrIGluIFByb2dyZXNzIiwidXJnZW5jeSI6IjQiLCJ1cmdlbmN5X2Rpc3BsYXlfdmFsdWUiOiI0IC0gTG93IiwidV9tYW51YWxfcmVhc3NpZ25tZW50X2NvdW50IjoiMCIsInByb2JsZW1faWQiOm51bGwsInByb2JsZW1faWRfZGlzcGxheV92YWx1ZSI6bnVsbCwidV9hcHBsaWNhdGlvbl9jYXRlZ29yeSI6bnVsbCwidV9hcHBsaWNhdGlvbl9jYXRlZ29yeV9kaXNwbGF5X3ZhbHVlIjpudWxsLCJjb21wYW55IjpudWxsLCJjb21wYW55X2Rpc3BsYXlfdmFsdWUiOm51bGwsInVfdHlwZSI6bnVsbCwidV90eXBlX2Rpc3BsYXlfdmFsdWUiOm51bGwsImFjdGl2aXR5X2R1ZSI6IiIsInNldmVyaXR5IjoiMyIsInNldmVyaXR5X2Rpc3BsYXlfdmFsdWUiOiIzIC0gTG93IiwidV9yZXF1ZXN0IjpudWxsLCJ1X3JlcXVlc3RfZGlzcGxheV92YWx1ZSI6bnVsbCwib3ZlcnZpZXciOm51bGwsInVfZnVuY3Rpb25faW1wYWN0X3R5cGUiOm51bGwsInVfZnVuY3Rpb25faW1wYWN0X3R5cGVfZGlzcGxheV92YWx1ZSI6bnVsbCwidV9yZWNvbnZlbmVfYXBwcm92ZWQiOiIwIiwiY29tbWVudHMiOm51bGwsImFwcHJvdmFsIjoibm90IHJlcXVlc3RlZCIsImFwcHJvdmFsX2Rpc3BsYXlfdmFsdWUiOiJOb3QgWWV0IFJlcXVlc3RlZCIsImR1ZV9kYXRlIjoiIiwic3lzX21vZF9jb3VudCI6IjAiLCJyZW9wZW5fY291bnQiOiIwIiwic3lzX3RhZ3MiOiIiLCJ1X2VzdGltYXRlZF90YXNrX3RpbWUiOiIiLCJ1X2NhbGwiOm51bGwsInVfY2FsbF9kaXNwbGF5X3ZhbHVlIjpudWxsLCJ1X3dlYmhvb2tzIjpudWxsLCJ1X3RpbWVfdG9fZXNjYWxhdGUiOiIiLCJsb2NhdGlvbiI6bnVsbCwibG9jYXRpb25fZGlzcGxheV92YWx1ZSI6bnVsbCwidV9idXNpbmVzc19pbXBhY3Rfc3RhdGVtZW50IjpudWxsLCJjYXRlZ29yeSI6Im5ldHdvcmsiLCJjYXRlZ29yeV9kaXNwbGF5X3ZhbHVlIjoiTmV0d29yayIsInVfdGltZV90b19jb25maXJtIjoiIiwiY3VzdG9tZXJfZW1haWwiOiJNQVVSSUNJTy5KSU1FTkVaMEB3YWxtYXJ0LmNvbSIsImN1c3RvbWVyX3ByaW1hcnlfcGhvbmUiOiIiLCJzaXRlX25hbWUiOiIiLCJzaXRlX3R5cGUiOiIiLCJzaXRlX2Jhbm5lciI6IiIsInNpdGVfZm9ybWF0IjoiIiwic2l0ZV9zdHJlZXQiOiIiLCJzaXRlX3N0YXRlIjoiIiwic2l0ZV96aXAiOiIiLCJzaXRlX2NpdHkiOiIiLCJzaXRlX2xvbmdpdHVkZSI6IiIsInNpdGVfbGF0aXR1ZGUiOiIiLCJzaXRlX2NvbnRhY3QiOiIiLCJzaXRlX2NvbnRhY3RfZW1haWwiOiIiLCJzaXRlX2NvbnRhY3RfcGhvbmUiOiIiLCJzaXRlX2NvdW50cnkiOiIiLCJzaXRlIjoiIiwicHJvZHVjdF9uYW1lIjoiIiwicHJvZHVjdF9tb2RlbF9udW1iZXIiOiIiLCJwcm9kdWN0X3NlcmlhbF9udW1iZXIiOiIifQ=="
    wmJson = json.loads(base64.b64decode(wmEncoded).decode())
    wmSysID = wmJson.get("sys_id")
    modCount = int(wmJson.get("sys_mod_count"))
    wmNumber = wmJson.get("number")
    wmState = wmJson.get("state")
    wmModBy = wmJson.get("sys_updated_by")#"svcsn_inc_sonda_nfabric_noc_01"
    wmWorkNotes = wmJson.get("work_notes")
    wmClosenotes = wmJson.get("close_notes")
    wmDescription = wmJson.get("description")
    if wmDescription != "":
        wmDescription = "No hay descripcion disponible"
    wmSummary = wmJson.get("short_description")

    if wmModBy != "svcsn_inc_sonda_nfabric_noc_01":
        if modCount == 0:
            print("Acción: Crear caso en Aranda")
            ticketAranda = creacionAranda(conn,tokenSonda,wmDescription,wmSummary,wmNumber)
            print("Creado en Aranda: "+str(ticketAranda))
            sig_time = getSignature("private_key.key","4ad282df-7baf-4cbf-b828-70729156782b",1)
            #---Sacar TOKEN de Walmart--#
            updateCorrelationWm(tokenWm,sig_time.get("timestamp"),sig_time.get("signature"),wmSysID,ticketAranda)
            print(wmState)
            if wmState == "2":
                time.sleep(15)
                jsonAranda = getTicketInfo(conn,ticketAranda,tokenSonda)
                id = jsonAranda.get("id")
                itemType = jsonAranda.get("itemType")
                modelId = jsonAranda.get("modelId")
                stateId = jsonAranda.get("stateId")
                adds = getAdditionalFields(conn,tokenSonda,id,itemType,modelId,stateId)
                addsList = adds.get("content")

                ticketDic = {
                    "categoryId": jsonAranda.get("categoryId"),
                    "commentary": jsonAranda.get("commentary"),
                    "customerId": jsonAranda.get("customerId"),
                    "description": jsonAranda.get("description"),
                    "itemType": jsonAranda.get("itemType"),
                    "itemVersion": jsonAranda.get("itemVersion"),
                    "modelId": jsonAranda.get("modelId"),
                    "registryTypeId": jsonAranda.get("registryTypeId"),
                    "responsibleId":jsonAranda.get("responsibleId"),
                    "serviceId": jsonAranda.get("serviceId"),
                    "stateId": 31803,
                    "subject": jsonAranda.get("subject"),
                    "listAdditionalField": addsList
                }
                print(ticketDic)
                cambiaEstado(conn,tokenSonda,ticketAranda,ticketDic)
                print("Estado Modificado a WIP")

        elif modCount > 0:
            sqlOld = "select wmt.wm_id,wmt.wm_sys_mod_count, wmt.wm_number, wmt.wm_state, convert_from(decode(wmt.wm_work_notes, 'base64'), 'UTF8') as work_notes FROM public.wm_tarea wmt where wmt.wm_number = '"+wmNumber+"' and wmt.wm_sys_mod_count = "+str(modCount-1)
            estado, registro = ejecuta_sql(sqlOld)
            
            #ticketAranda = 8467218 #temporal
            ticketAranda = wmJson.get("correlation_id")

            jsonAranda = getTicketInfo(conn,ticketAranda,tokenSonda)
            id = jsonAranda.get("id")
            itemType = jsonAranda.get("itemType")
            modelId = jsonAranda.get("modelId")
            stateId = jsonAranda.get("stateId")

            adds = getAdditionalFields(conn,tokenSonda,id,itemType,modelId,stateId)
            addsList = adds.get("content")
            print("Eventos de comentario o estado")
            """
            for j in registro:
                estadoOld = j[3]
                notaOld = j[4]

                if wmState != estadoOld and (wmState == 2 or wmState == 6):
                    print("Acción: Cambiar estado")
                    #assigned 15, in progress 2, resolved 6
                    
                    print("Estado Walmart: "+wmState)
                    nuevoStatus = 0
                    if wmState == "2":
                        nuevoStatus = 31803
                    elif wmState == "6":
                        nuevoStatus = 31809
                    print("Nuevo estado Aranda: "+str(nuevoStatus))

                    ticketDic = {
                        "categoryId": jsonAranda.get("categoryId"),
                        "commentary": wmClosenotes if wmState == 6 else jsonAranda.get("commentary"),
                        "customerId": jsonAranda.get("customerId"),
                        "description": jsonAranda.get("description"),
                        "itemType": jsonAranda.get("itemType"),
                        "itemVersion": jsonAranda.get("itemVersion"),
                        "modelId": jsonAranda.get("modelId"),
                        "registryTypeId": jsonAranda.get("registryTypeId"),
                        "responsibleId":jsonAranda.get("responsibleId"),
                        "serviceId": jsonAranda.get("serviceId"),
                        "stateId": nuevoStatus,
                        "subject": jsonAranda.get("subject"),
                        "listAdditionalField": addsList
                    }
                    print(ticketDic)
                    cambiaEstado(conn,tokenSonda,ticketAranda,ticketDic)

                elif wmWorkNotes != notaOld:
                    print("Acción: insertar comentario")
                    noteDic = {
                        "description": wmWorkNotes,
                        "itemType": itemType,
                    }
                    comentarioAranda(conn,tokenSonda,ticketAranda,noteDic)
                else:
                    print("No hay cambios.\n")
            
        #modificar linea procesada a estado 20
        sqlUpdate = "UPDATE wm_tarea SET id_status = 20 WHERE wm_id = "+str(i[0])
        ejecuta_sql(sqlUpdate)
        """
    else:
        print("Linea ejecutada por usuario {}. No se integra",format(wmModBy))

if __name__ == "__main__":
    #main(sys.argv)
    main()