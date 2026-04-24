from datetime import datetime
import http.client
import sys, time, json, base64
import os
import pprint
import psycopg2
import gzip
from io import BytesIO
from base64 import b64encode, b64decode 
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
    'Content-Type': 'application/json',
    'Cookie': 'AuthCookieASMS=5BE889F4D97EF938E66D733E4B0B769B6FA2D70D913AC701F5DEE19EB05B489E0783C29D9301BD69CC3A2E83EB24147122524317E13535373355D1E1DED97D0B96390B4EA81117808C9BDB67834CFA385B1676CFA5C1F8856342DCD5D84D468163759B9BF2825DED5D845410D209CB863D311BD0CBAF9FE4E04325DC9A138F09BC4CC55828DD59F092278F5BD0F02EDAC2F7B1B39CAC806BAEAC876E9F0D2F469BBFF68ADB15416075784F64A0469E30BD45EEF68353183438DDA6518784D491EB048F887F513A38342F467DF6439777742B1AE8F6F9A4DDF2C8372308A47C2F670353573F10F93536335640AF69C6C953986B72B38E95F86A8DCC633F5D2915550B34E27F5FEF4554E1E8AD97B8D1D68DB91C1D30E88E78025BDF6FFA6B5E4F07DF580CFAB5F84B110B34906EA97E0CFED0CA38325FB25516DCE3EDE520F0A1'
    }
    conn.request("POST", "/asmsapi/api/v9/item/", payload, headers)
    res = conn.getresponse()
    data = res.read()
    jsonString = data.decode("utf-8")
    jsonDic = json.loads(jsonString)
    #devolver JSON de creación
    return jsonDic.get("id")

def insertComment(token,timestamp,signature,idTicketWm,ticketSonda):
    conn = http.client.HTTPSConnection("developer.api.us.stg.walmart.com")
    payload = json.dumps({
    "work_notes": "ID de sonda Incorporado: {}".format(ticketSonda)
    })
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
            conn.request("POST", "/api-proxy/service/SERVICEMANAGEMENT/INCIDENT/v1/api/wms/incident/update/"+idTicketWm, payload, headers)
            res = conn.getresponse()
            data = res.read()
            jsonString = data.decode("utf-8")
            break
        except:
            buf = BytesIO(data)
            with gzip.GzipFile(fileobj=buf) as gzipped_file:
                content = gzipped_file.read().decode('utf-8')
                print(content)
            print("Error de codificación. Reintentando llamada...")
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
    "description": noteDic.get("description"),
    "itemType": noteDic.get("itemType"),
    "visible": True
    })
    headers = {
    'X-Authorization': 'Bearer '+token,
    'Content-Type': 'application/json',
    'Cookie': 'AuthCookieASMS=8E47516A9F6C225DE478688B4D9508F694DCBC1AA24E5BD3051B967642F4E4AFA029F9B48EF05C8CFAA1916AEDEB8E80C7BCDC05EEE3DD1C297350214A0B73B90090FF82249A2798D0988D23FFBDC18E540596977EC9635FE53D8DA842E8E75397A28C239A062A5E9AA0CDDC54F576E68EE87A498B71B97F5A5E2B40DFEF29EB3D1541BF96863FF0D30D664E45546E80A9AB22B5C20C28C16C83EC3A07EDC28E247D7E51A714B8AD04894D5524F6C4BF1495B4E181D34D15E95B8A99DF4414FD38B34FE4B3775570BC07BC2501F9C32A3D730579D239BFB6BBC197169BCFD2A2D7489CD542F2684D4CCC0D5112482ED30056E6F1938BD4A39A4CED1115DDA0E5A9E8E8B50099758A2B986D389FD6A853D9B80D51264DF22350035583697E0DBDE5E74E49E8496F1EDE267EB8B36AD684DAF7BE6804D1DB1EB6732352899F0361'
    }
    conn.request("POST", "/asmsapi/api/v9/item/"+str(ticketAranda)+"/note", payload, headers)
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

    tokenFile = open("tokenSonda.txt","r",encoding="utf-8")
    tokenSonda = tokenFile.readline().replace("\n","")
    tokenFile.close()
    
    #Pendiente: Obtención de token Walmart mediante llamada GET
    tokenWm = "eyJraWQiOiI5ZWMyNTJiZi1hYjliLTQ0ODktYTZkNi1kNjhkNTRhYzdmYzkiLCJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiZGlyIn0..mXggHJLiC7hMm3E3.1P2RuDEVs2lDOwxuuK7n3QJ_APTX8Sk3ENHGMhHQGumrIBnAhe2VQJDkfWX0EzQZag8JqHlocG8bEYVTNhzER7cCEuHyILaP0ZG7taEXVUwf1JHyDfkqGZBmo0x44Xv8vpw2i0j0zXmYbgeXsfbg6cEzs7lVrHjAMGNzl8EEODcR_-OF9Byxutib-S-MQsVN9IbJn908DnmUpD498ASrtGC1FQckWOh9N7teMP0bs93bQtKqlBXhQLlqQROFZmcS7cClV1DY7z_-AqV_GYpsjhf4Yl0eoJdckHAr39k4pv1ubbVK0gmt5PKZkQ3bfWdqlLtEOXDeCotM1Y1oE-2EMO-lbyaM4Ipv0Y-anMqt5Bejt9nIQHxhscPcVt8XcalVcf06kS2Mc6afwhRxyQj3uQ8L6MNu3K1crJfS1tfxewAAuuFVfWF4ERtxjQkppGTmJK038toUS_Ynsw3ABiC6s8aeuMXV_9AShOUQ99v705dena-cyQaFNEQ0OtxochqoOHCLQlfMv4vruL7W-9jQ1QJPUBeZEi7casvkWeO2IxACP6no9PjCHAPGJ0qHIsFWOrxyhUDru4dz3F4Bj01efaF7I-gYleay63n7OuNyajYQOhY9T2a0LbT7iMbiipRlV-6fVJv9Gd91LOCdcHxHuxoNIJL6aQeDiyE_uxkXZjneh4TEEy8PzQEm6ZxaF7Sh0km0142Ic4tutaTB-5Hu1yQ6MbpLZzulfgwdAD3GM7vuTbQkQ-SBBhXfS-C0g_Dh9xxIt32T0qMQr9t0HbXp2j5lPq9iGY4Zqntc_MMf7DitpM0_Udnp8o0TOwqDIS8GTGpfDFlcAM7O8EG1o1BOKfYHtWNHo30cM1rogO_ivV9vuo8vqc0whWC5eAyDjWddcnGAxxskgOI3V6A.84lyITXwmUXcEdkgxOak_Q"

    #Consulta lineas sin procesar
    str_sql = "SELECT wmt.wm_id,wmt.wm_sys_id, wmt.wm_sys_mod_count, wmt.wm_number, wmt.wm_state, wmt.id_status, wmt.wm_state_display_value, wmt.wm_sys_updated_on, convert_from(decode(wmt.wm_work_notes, 'base64'), 'UTF8') as work_notes, wmt.wm_assigned_to_display_value, wmt.wm_assignment_group_display_value, wmt.wm_description,tar.data_input,convert_from(decode(tar.data_input, 'base64'), 'UTF8') AS json_input, wmt.comentary FROM public.wm_tarea wmt inner join public.tarea tar on wmt.id_task = tar.id_task where wmt.id_status = 10 order by wmt.wm_sys_updated_on asc"
    estado, filas = ejecuta_sql(str_sql)

    #Recorre lineas sin procesar
    for i in filas:
        print("--Linea nueva--")
        wmEncoded = i[12]
        ticketAranda = i[14]
        wmJson = json.loads(base64.b64decode(wmEncoded).decode())
        wmSysID = wmJson.get("sys_id")
        modCount = int(wmJson.get("sys_mod_count"))
        wmNumber = wmJson.get("number")
        wmState = int(wmJson.get("state"))
        wmModBy = wmJson.get("sys_updated_by")#no debe ser "svcsn_inc_sonda_nfabric_noc_01"
        wmWorkNotes = wmJson.get("work_notes")
        wmClosenotes = wmJson.get("close_notes")
        wmDescription = wmJson.get("description")#Validar que no esté vacía
        if wmDescription != "":
            wmDescription = "No hay descripcion disponible"
        wmSummary = wmJson.get("short_description")

        if wmModBy != "svcsn_inc_sonda_nfabric_noc_01":
            if modCount == 0:
                print("Acción: Crear caso en Aranda")
                ticketAranda = creacionAranda(conn,tokenSonda,wmDescription,wmSummary,wmNumber)
                print("Creado en Aranda: "+str(ticketAranda))
                sig_time = getSignature("private_key.key","4ad282df-7baf-4cbf-b828-70729156782b",1)
                #Devuelve el caso de Aranda en un comentario
                insertComment(tokenWm,sig_time.get("timestamp"),sig_time.get("signature"),wmSysID,ticketAranda)
                if wmState == 2:
                    time.sleep(10)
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
                    cambiaEstado(conn,tokenSonda,ticketAranda,ticketDic)
                    print("Estado Modificado a WIP")
                sqlUpdate = "UPDATE wm_tarea SET id_status = 20, comentary = "+str(ticketAranda)+" WHERE wm_id = "+str(i[0])
                ejecuta_sql(sqlUpdate)
            elif modCount > 0:
                sqlOld = "select wmt.wm_id,wmt.comentary,wmt.wm_sys_mod_count, wmt.wm_number, wmt.wm_state, convert_from(decode(wmt.wm_work_notes, 'base64'), 'UTF8') as work_notes FROM public.wm_tarea wmt where wmt.wm_number = '"+wmNumber+"' and wmt.wm_sys_mod_count = "+str(modCount-1)
                estado, ticketOld = ejecuta_sql(sqlOld)
                
                #En la línea encontrada, extrae el caso Aranda, el estado anterior y la nota anterior
                for j in ticketOld:
                    ticketAranda = j[1]
                    estadoOld = j[4]
                    notaOld = j[5]
                    print("Ticket Aranda encontrado: "+str(ticketAranda))
                    print("Estado nuevo: "+str(wmState))
                    print("Estado anterior: "+str(estadoOld))

                    jsonAranda = getTicketInfo(conn,ticketAranda,tokenSonda)
                    id = jsonAranda.get("id")
                    itemType = jsonAranda.get("itemType")
                    modelId = jsonAranda.get("modelId")
                    stateId = jsonAranda.get("stateId")

                    adds = getAdditionalFields(conn,tokenSonda,id,itemType,modelId,stateId)
                    addsList = adds.get("content")

                    if wmState != estadoOld and (str(wmState) == "2" or (str(wmState) == "6" or str(wmState) == "11")):
                        print("Acción: Cambiar estado")
                        #assigned 15, in progress 2, resolved 6, pending 11
                        print("Estado Walmart: "+str(wmState))
                        solucion = jsonAranda.get("commentary")
                        nuevoStatus = 0
                        if str(wmState) == "2" or str(wmState) == "15":
                            nuevoStatus = 31803
                        elif str(wmState) == "6":
                            solucion = wmClosenotes
                            nuevoStatus = 31809
                        elif str(wmState) == "11":
                            nuevoStatus = 31810
                        print("Nuevo estado Aranda: "+str(nuevoStatus))

                        ticketDic = {
                            "categoryId": jsonAranda.get("categoryId"),
                            "commentary": solucion,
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
                        sqlUpdate = "UPDATE wm_tarea SET id_status = 20, comentary = "+str(ticketAranda)+" WHERE wm_id = "+str(i[0])
                        ejecuta_sql(sqlUpdate)
                    elif wmWorkNotes != notaOld:
                        if wmWorkNotes != "":
                            print("Acción: insertar comentario")
                            noteDic = {
                                "description": wmWorkNotes.split(" (work_notes) ")[1],
                                "itemType": itemType,
                            }
                            comentarioAranda(conn,tokenSonda,ticketAranda,noteDic)
                        else:
                            print("Nota vacía")
                        sqlUpdate = "UPDATE wm_tarea SET id_status = 20, comentary = "+str(ticketAranda)+" WHERE wm_id = "+str(i[0])
                        ejecuta_sql(sqlUpdate)
                    else:
                        print("No hay cambios.\n")
                        sqlUpdate = "UPDATE wm_tarea SET id_status = 20, comentary = "+str(ticketAranda)+" WHERE wm_id = "+str(i[0])
                        ejecuta_sql(sqlUpdate)
        else:
            print("Linea ejecutada por usuario "+wmModBy+". No se integra.")
            sqlUpdate = "UPDATE wm_tarea SET id_status = 20 WHERE wm_id = "+str(i[0])
            ejecuta_sql(sqlUpdate)

if __name__ == "__main__":
    #main(sys.argv)
    main()