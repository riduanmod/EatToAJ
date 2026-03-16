from flask import Flask, request, jsonify
import requests
from urllib.parse import urlparse, parse_qs
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import binascii
from datetime import datetime
import my_pb2
import output_pb2

# InsecureRequestWarning হাইড করার জন্য
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# ====================
# Config & Credits
# ====================
AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

DEVELOPER_CREDITS = {
    "Developer": "Riduanul Islam",
    "TelegramBot": "https://t.me/RiduanFFBot",
    "TelegramChannel": "https://t.me/RiduanOfficialBD"
}

# ====================
# Helper Functions
# ====================
def format_response(data, status_code=200):
    """
    যেকোনো রেসপন্সের সাথে অটোমেটিক ডেভেলপার ক্রেডিট যুক্ত করার জন্য গ্লোবাল ফাংশন।
    """
    # রেসপন্স ডাটার সাথে ক্রেডিট মার্জ করা হচ্ছে
    response_payload = {**data, **DEVELOPER_CREDITS}
    return jsonify(response_payload), status_code

def encrypt_message(plaintext, key_bytes, iv_bytes):
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
    padded_message = pad(plaintext, AES.block_size)
    return cipher.encrypt(padded_message)

def extract_access_token_from_eat(eat_token):
    """ EAT টোকেন থেকে Access Token এবং Open ID বের করার লজিক """
    try:
        url = f"https://api-otrss.garena.com/support/callback/?access_token={eat_token}"
        response = requests.get(url, allow_redirects=True, timeout=30, verify=False)
        
        if 'help.garena.com' in response.url:
            parsed_url = urlparse(response.url)
            params = parse_qs(parsed_url.query)
            
            if 'access_token' in params:
                access_token = params['access_token'][0]
                
                inspect_url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
                inspect_response = requests.get(inspect_url, timeout=15, verify=False)
                
                if inspect_response.status_code == 200:
                    token_data = inspect_response.json()
                    if 'open_id' in token_data:
                        return {
                            "success": True,
                            "access_token": access_token,
                            "open_id": token_data['open_id'],
                            "platform_type": token_data.get('platform', 4)
                        }
        return {"success": False, "error": "Invalid EAT Token or Redirection Failed."}
    except Exception as e:
        return {"success": False, "error": f"Token extraction error: {str(e)}"}

def generate_jwt_via_major_login(access_token, open_id, platform_type):
    """ Access Token ব্যবহার করে গেম সার্ভার থেকে চূড়ান্ত JWT (JWT Token) জেনারেট করা """
    try:
        game_data = my_pb2.GameData()
        game_data.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        game_data.game_name = "free fire"
        game_data.game_version = 1
        game_data.version_code = "1.120.1"
        game_data.os_info = "Android OS 9 / API-28 (PI/rel.cjw.20220518.114133)"
        game_data.device_type = "Handheld"
        game_data.network_provider = "Verizon Wireless"
        game_data.connection_type = "WIFI"
        game_data.screen_width = 1280
        game_data.screen_height = 960
        game_data.dpi = "240"
        game_data.cpu_info = "ARMv7 VFPv3 NEON VMH | 2400 | 4"
        game_data.total_ram = 5951
        game_data.gpu_name = "Adreno (TM) 640"
        game_data.gpu_version = "OpenGL ES 3.0"
        game_data.user_id = "Google|74b585a9-0268-4ad3-8f36-ef41d2e53610"
        game_data.ip_address = "172.190.111.97"
        game_data.language = "en"
        game_data.open_id = open_id
        game_data.access_token = access_token
        game_data.platform_type = platform_type
        game_data.field_99 = str(platform_type)
        game_data.field_100 = str(platform_type)

        serialized_data = game_data.SerializeToString()
        encrypted_data = encrypt_message(serialized_data, AES_KEY[:16], AES_IV[:16])
        hex_encrypted_data = binascii.hexlify(encrypted_data).decode('utf-8')

        url = "https://loginbp.ggpolarbear.com/MajorLogin"
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/octet-stream",
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB52"
        }
        edata = bytes.fromhex(hex_encrypted_data)

        response = requests.post(url, data=edata, headers=headers, timeout=15)

        if response.status_code == 200:
            try:
                example_msg = output_pb2.Garena_420()
                example_msg.ParseFromString(response.content)
                jwt_token = getattr(example_msg, "token", None)
                if jwt_token:
                    return {"success": True, "jwt_token": jwt_token}
            except:
                data_dict = response.json()
                if data_dict and "token" in data_dict:
                    return {"success": True, "jwt_token": data_dict["token"]}
                    
        return {"success": False, "error": "Failed to generate JWT from Game Server."}
    except Exception as e:
        return {"success": False, "error": f"MajorLogin Error: {str(e)}"}


# ====================
# API Routes
# ====================

@app.route("/get_access_token", methods=["GET"])
def api_get_access_token():
    """ শুধুমাত্র EAT টোকেন থেকে Access Token বের করার এন্ডপয়েন্ট """
    eat_token = request.args.get("eat_token")
    if not eat_token:
        return format_response({"success": False, "error": "eat_token is required"}, 400)
        
    result = extract_access_token_from_eat(eat_token)
    if result.get("success"):
        return format_response({
            "success": True,
            "message": "Access Token generated successfully",
            "access_token": result["access_token"],
            "open_id": result["open_id"]
        }, 200)
    else:
        return format_response(result, 400)


@app.route("/get_jwt_token", methods=["GET"])
def api_get_jwt_token():
    """ EAT বা Access Token থেকে চূড়ান্ত গেম JWT টোকেন জেনারেট করার এন্ডপয়েন্ট """
    eat_token = request.args.get("eat_token")
    access_token = request.args.get("access_token") # ইউজার চাইলে সরাসরি এক্সেস টোকেনও দিতে পারে
    
    if not eat_token and not access_token:
        return format_response({"success": False, "error": "Either eat_token or access_token is required"}, 400)
    
    # যদি EAT টোকেন দেওয়া হয়, তবে আগে Access Token বের করে নিতে হবে
    if eat_token:
        extraction_result = extract_access_token_from_eat(eat_token)
        if not extraction_result.get("success"):
            return format_response(extraction_result, 400)
            
        access_token = extraction_result["access_token"]
        open_id = extraction_result["open_id"]
        platform_type = extraction_result["platform_type"]
    else:
        # যদি সরাসরি Access Token দেয়, তাহলে Open ID ভেরিফাই করে নিতে হবে
        inspect_url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
        inspect_response = requests.get(inspect_url, timeout=15, verify=False)
        if inspect_response.status_code != 200 or 'open_id' not in inspect_response.json():
             return format_response({"success": False, "error": "Invalid Access Token provided."}, 400)
             
        token_data = inspect_response.json()
        open_id = token_data['open_id']
        platform_type = token_data.get('platform', 4)

    # এবার Access Token দিয়ে JWT বের করার পালা
    jwt_result = generate_jwt_via_major_login(access_token, open_id, platform_type)
    
    if jwt_result.get("success"):
        return format_response({
            "success": True,
            "message": "JWT Token generated successfully",
            "jwt_token": jwt_result["jwt_token"]
        }, 200)
    else:
        return format_response(jwt_result, 400)


if __name__ == "__main__":
    app.run(debug=False, host='0.0.0.0', port=5002)
