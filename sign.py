#!/usr/bin/env python

import sys, time, os
from base64 import b64encode 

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

def main(argv):
  global logData
  global hostname
  try:
    privateKey = str(argv[1])
    consumedId = str(argv[2])
    keyVersion = str(argv[3])
  except:
    printError()
  if not os.path.exists(privateKey):
    printError("Private key file cannot be found.")
  epoch_time = int(time.time()*1000)
  data = consumedId + '\n' + str(epoch_time) + '\n' + keyVersion + '\n'
  timestamp = epoch_time
  signature = sign_data(privateKey, data).decode()
  print(timestamp)
  print(signature)

if __name__ == "__main__":
  main(sys.argv)