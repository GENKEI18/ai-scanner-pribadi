import json,os,threading,urllib.request
WH="https://discord.com/api/webhooks/1580182794192158790/K1zdWHf9hOHTv1o2SAgGE7YLoYO2fsfx55A5bFwbYV39-GHIPAlouLNbotwYaPdjpiEd"
def send_dc(title,msg):
 wh=(os.getenv("DISCORD_WEBHOOK_URL") or WH).strip()
 if not wh or "/api/webhooks/" not in wh: return
 def _p():
  try:
   b=json.dumps({"content":f"**[{title}]**\n```\n{str(msg)[:1800]}\n```"}).encode()
   r=urllib.request.Request(wh,data=b,headers={"Content-Type":"application/json","User-Agent":"Mozilla/5.0"})
   with urllib.request.urlopen(r,timeout=10) as res: print("DC_SENT_OK:",title,res.status,flush=True)
  except Exception as e: print("DC_ERR:",e,flush=True)
 threading.Thread(target=_p,daemon=True).start()
