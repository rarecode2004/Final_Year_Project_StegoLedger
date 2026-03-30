
from flask_cors import CORS
from flask import *
app = Flask(__name__)
cors = CORS(app)
app.config['CORS_HEADERS'] = 'Content-Type'
app.config['SECRET_KEY'] = 'your_secret_key'
import sqlite3 
import os
import datetime
from werkzeug.utils import secure_filename
import hashlib
from dwt import *

from blockchain import deploy_contract,load_contract
from web3 import Web3

GANACHE_URL = "http://127.0.0.1:7545"
UPLOAD_FOLDER = "uploads"  # Directory to save files
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)  # Create folder if not exists
def connect():
        return sqlite3.connect("chat.db")


@app.route('/', strict_slashes=False)
def home():
    return render_template("index.html") 
@app.route('/chat/updatechat', methods=["POST"], strict_slashes=False)
def updatechat():
    r=request.json
    mydb = connect()
    d="update chat set senderid ='%s',receiverid ='%s',message ='%s',currentdata ='%s',filename ='%s',status ='%s' where cid='%s'"%(r['senderid'],r['receiverid'],r['message'],r['currentdata'],r['filename'],r['status'],r['cid'])
    mycursor = mydb.cursor()
    mycursor.execute(d)
    mydb.commit()
    mydb.close()
    return 's'
    
@app.route('/chat/viewchat', methods=["POST"], strict_slashes=False)
def viewchat():
        mydb = connect()
        mycursor = mydb.cursor()
        tx="select *   from chat"
        mycursor.execute(tx)
        e=mycursor.fetchall()
        mydb.close()
        return json.dumps(e)


@app.route('/chat/deletechat', methods=["POST"], strict_slashes=False)
def deletechat():
        r=request.json
        mydb = connect()
        mycursor = mydb.cursor()
        tx="delete from chat where cid={0}".format(r['id'])
        mycursor.execute(tx)
        mydb.commit()
        mydb.close()
        return 's'
@app.route('/insertusers', methods=["POST","GET"], strict_slashes=False)
def insertusers():
    if request.method=="POST":
        r=dict(request.form)
        r['designation']=""
        r['isapproved']="yes"
        mydb = connect()
        mycursor = mydb.cursor()
        tx = 'select uid from users order by uid desc limit 1'
        mycursor.execute(tx)
        e = mycursor.fetchall()
        if len(e) == 0:
                eid = 1
        else:
                eid = e[0][0]+1
        d="insert into users(uid,uname,email,mobile,password,isapproved,address,privatekey)values ('%s','%s','%s','%s','%s','%s','%s','%s')"%(eid,r['uname'],r['email'],r['mobile'],r['password'],r['isapproved'],r['address'],r['privatekey'])
        mycursor = mydb.cursor()
        mycursor.execute(d)
        mydb.commit()
        mydb.close()
        return redirect("/")
    else:
          return render_template("reg.html")
    
@app.route('/chat/updateusers', methods=["POST"], strict_slashes=False)
def updateusers():
    r=request.json
    mydb = connect()
    d="update users set uname ='%s',email ='%s',mobile ='%s',role ='%s',password ='%s',isapproved ='%s' where uid='%s'"%(r['uname'],r['email'],r['mobile'],r['role'],r['password'],r['isapproved'],r['uid'])
    mycursor = mydb.cursor()
    mycursor.execute(d)
    mydb.commit()
    mydb.close()
    return 's'
@app.route('/chat/approveusers', methods=["POST"], strict_slashes=False)
def approveusers():
    r=request.json
    mydb = connect()
    d="update users set isapproved ='%s' where uid='%s'"%("yes",r['uid'])
    mycursor = mydb.cursor()
    mycursor.execute(d)
    mydb.commit()
    mydb.close()
    return 's'
    
@app.route('/chat/viewusers', methods=["POST"], strict_slashes=False)
def viewusers():
        mydb = connect()
        mycursor = mydb.cursor()
        tx="select *   from users"
        mycursor.execute(tx)
        e=mycursor.fetchall()
        mydb.close()
        return json.dumps(e)

@app.route('/chat/viewusersbyid', methods=["POST"], strict_slashes=False)
def viewusersbyid():
        r=request.json
        mydb = connect()
        mycursor = mydb.cursor()
        tx="select *   from users where uid!='%s'"%(r["id"])
        mycursor.execute(tx)
        e=mycursor.fetchall()
        mydb.close()
        return json.dumps(e)
@app.route('/chat/deleteusers', methods=["POST"], strict_slashes=False)
def deleteusers():
        r=request.json
        mydb = connect()
        mycursor = mydb.cursor()
        tx="delete from users where uid={0}".format(r['id'])
        mycursor.execute(tx)
        mydb.commit()
        mydb.close()
        return 's'

@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/insertchat", methods=["POST"])
def insertchat():
    import os, datetime, hashlib, json
    from dwt import encrypt_message_auto, embed_rgb, safe_to_embed
    from blockchain import deploy_contract

    senderid = session["id"]
    receiverid = request.form["receiverid"]
    message = request.form["message"]
    file = request.files.get("file")

    mydb = connect()
    cur = mydb.cursor()

    # 🔢 Generate CID
    cur.execute("SELECT IFNULL(MAX(cid),0)+1 FROM chat")
    cid = cur.fetchone()[0]

    # 📁 Create folders
    os.makedirs("static/uploads", exist_ok=True)
    os.makedirs("static/stego", exist_ok=True)

    upload_path = f"static/uploads/{cid}_{file.filename}"
    stego_path = f"static/stego/{cid}_stego.png"
    file.save(upload_path)

    # 🧠 STEGO RISK CHECK
    risk_score, is_safe = safe_to_embed(upload_path, len(message))

    if not is_safe:
        mydb.close()
        return json.dumps({
            "status": "error",
            "reason": "HIGH_RISK",
            "risk": round(risk_score, 3),
            "message": "Image too risky for secure embedding"
        })

    # 🔐 AUTO encryption (NORMAL / PARALLEL)
    encrypted_payload, key, enc_type = encrypt_message_auto(
        message,
        upload_path
    )

    # ⛓ Blockchain (hash only)
    cur.execute("SELECT address FROM users WHERE uid != ? LIMIT 1", (senderid,))
    receiver_address = cur.fetchone()[0]
    print(receiver_address)

    w3, acct, contract_addr, abi = deploy_contract(receiver_address)
    contract = w3.eth.contract(address=contract_addr, abi=abi)

    msg_hash = hashlib.sha256(message.encode()).hexdigest()
    contract.functions.set(msg_hash).transact({"from": acct})

    # 🖼 DWT embed
    embed_rgb(upload_path, encrypted_payload, stego_path)

    # 💾 Save chat
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sql = """
    INSERT INTO chat
    (cid, senderid, receiverid, message, currentdata,
     filename, status, contract_address, privatekey, enc_type)
    VALUES (?,?,?,?,?,?,?,?,?,?)
    """

    cur.execute(sql, (
        cid,
        senderid,
        receiverid,
        "[SECURE IMAGE MESSAGE]",
        now,
        stego_path,
        0,
        contract_addr,
        key.hex(),
        enc_type
    ))

    mydb.commit()
    mydb.close()

    # ✅ SUCCESS RESPONSE (for frontend display)
    return json.dumps({
        "status": "success",
        "enc_type": enc_type,
        "risk": round(risk_score, 3),
        "message": "Message Sent Securely"
    })




@app.route('/getchat', methods=["POST"])
def getchat():
    toid = request.form["toid"]
    uid = session["id"]

    mydb = connect()
    cur = mydb.cursor()

    sql = """
    SELECT *
    FROM chat
    WHERE (senderid =? AND receiverid =?)
       OR (senderid =? AND receiverid =?)
    ORDER BY currentdata
    """

    cur.execute(sql, (uid, toid, toid, uid))
    data = cur.fetchall()

    mydb.close()

    return json.dumps({"chat": data}, default=str)
@app.route('/chatscreen', methods=["GET"])
def chatscreen():

    mydb = connect()
    mycursor = mydb.cursor()

    tx = """
    SELECT u.uid, u.uname, u.email,
    IFNULL((SELECT COUNT(*) 
            FROM chat 
            WHERE senderid = u.uid 
            AND receiverid = ? 
            AND reads = 0),0) as unread
    FROM users u
    WHERE u.uid != ?
    """

    mycursor.execute(tx,(session["id"],session["id"]))
    e = mycursor.fetchall()

    mydb.close()

    return render_template("chatscreen.html", e=e)
@app.route("/logout")
def logout():
    session.clear()   # remove all session data
    return redirect("/login")

@app.route("/mark_read", methods=["POST"])
def mark_read():

    senderid = request.form["senderid"]
    receiverid = session["id"]

    mydb = connect()
    cur = mydb.cursor()

    cur.execute(
        "UPDATE chat SET reads = 1 WHERE senderid=? AND receiverid=? AND reads=0",
        (senderid, receiverid),
    )

    mydb.commit()
    mydb.close()

    return "ok"
@app.route('/login', methods=["POST","GET"])
def login():

    if request.method == "POST":

        r = dict(request.form)

        # admin login
        if r["email"] == "admin@gmail.com" and r["password"] == "1212":
            session["admin"] = True
            return redirect("/admin")

        con = connect()

        q = "SELECT uid,uname,isapproved FROM users WHERE email=? AND password=?"
        v = con.execute(q,(r["email"],r["password"])).fetchone()

        if v:
            session["id"] = v[0]
            session["name"] = v[1]
            return redirect("/chatscreen")

        else:
            return render_template("login.html",error="Unable to Login")

    return render_template("login.html")
@app.route('/admin')
def admin():

    if "admin" not in session:
        return redirect("/login")

    con = connect()
    cur = con.cursor()

    # total users
    cur.execute("SELECT COUNT(*) FROM users")
    total_users = cur.fetchone()[0]

    # total messages
    cur.execute("SELECT COUNT(*) FROM chat")
    total_messages = cur.fetchone()[0]

    # normal encryption messages
    cur.execute("SELECT COUNT(*) FROM chat WHERE enc_type='NORMAL'")
    normal_count = cur.fetchone()[0]

    # parallel encryption messages
    cur.execute("SELECT COUNT(*) FROM chat WHERE enc_type='PARALLEL'")
    parallel_count = cur.fetchone()[0]

    # unread messages
    cur.execute("SELECT COUNT(*) FROM chat WHERE reads=0")
    unread_count = cur.fetchone()[0]

    con.close()

    return render_template(
        "admin.html",
        total_users=total_users,
        total_messages=total_messages,
        normal_count=normal_count,
        parallel_count=parallel_count,
        unread_count=unread_count
    )
@app.route("/decrypt_image", methods=["POST"])
def decrypt_image():
    filename = request.form["filename"]
    contract_address = request.form["contract"]
    key_hex = request.form["key"]
    enc_type = request.form.get("enc_type")  # NORMAL / PARALLEL

    # 🔐 Load stego image
    image_path = filename

    # 🧩 Extract encrypted payload (DWT)
    payload = extract_rgb(image_path)

    # 🔓 Decrypt payload
    key = bytes.fromhex(key_hex)
    plaintext = decrypt_message_auto(payload, key, enc_type)

    # ⛓ Blockchain verification
    w3 = Web3(Web3.HTTPProvider(GANACHE_URL))
    contract = load_contract(w3, contract_address)

    msg_hash = hashlib.sha256(plaintext.encode()).hexdigest()
    chain_hash = contract.functions.get().call()

    if msg_hash != chain_hash:
        return "❌ DATA TAMPERED"

    return plaintext
if __name__ == '__main__':
        app.run("0.0.0.0",debug=True) 