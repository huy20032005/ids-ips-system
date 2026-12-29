import subprocess
import os
import time
import psycopg2
import threading
from collections import Counter
from cryptography.fernet import Fernet
from config import SAMBA_SHARE_DIR, SAMBA_OWNER

RANSOMWARE_EXTENSIONS = ('.locked', '.enc', '.encrypted', '.crypt')
WHITELIST_IPS = ["151.101.1.91", "127.0.0.1", "LOCAL_IP",]

BLOCKED_IPS = set()
BLOCKED_LOCK = threading.Lock()

def get_attacker_ip(record_ids, db_config):
    if not record_ids:
        return None
    try:
        conn = psycopg2.connect(**db_config)
        cur = conn.cursor()
        query = "SELECT src_ip FROM agent_records WHERE record_id IN %s"
        cur.execute(query, (tuple(record_ids),))
        rows = cur.fetchall()
        cur.close()
        conn.close()
        
        if rows:
            ips = [row[0] for row in rows if row[0] and row[0] not in WHITELIST_IPS]
            if ips:
                return Counter(ips).most_common(1)[0][0]
        return None
    except Exception as e:
        print(f"[!] Lỗi truy vấn src_ip từ CSDL: {e}")
        return None

def block_ip(ip_address):
    if ip_address in WHITELIST_IPS:
        return False, f"Bỏ qua IP {ip_address} (Whitelist)."
        
    with BLOCKED_LOCK:
        BLOCKED_IPS.add(ip_address)
        
    try:
       
        check_cmd = ["sudo", "iptables", "-t", "raw", "-C", "PREROUTING", "-s", ip_address, "-j", "DROP"]
        check_result = subprocess.run(check_cmd, capture_output=True)
        
        if check_result.returncode == 0:
            
            return True, f"IP {ip_address} is successfully blocked!"
            
        cmd = ["sudo", "iptables", "-t", "raw", "-I", "PREROUTING", "1", "-s", ip_address, "-j", "DROP"]
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        return True, f"Đã chặn IP {ip_address} qua iptables."
    except subprocess.CalledProcessError as e:
        return False, f"Lỗi chặn IP: {e.stderr.strip()}"

def unblock_ip(ip_address):
    with BLOCKED_LOCK:
        BLOCKED_IPS.discard(ip_address)
    try:
        cmd = ["sudo", "iptables", "-t", "raw", "-D", "PREROUTING", "-s", ip_address, "-j", "DROP"]
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        return True, f"Đã gỡ chặn IP {ip_address} thành công."
    except subprocess.CalledProcessError as e:
        return False, f"Lỗi gỡ chặn: {e.stderr.strip()}"
 
def disable_samba_account_by_ip(ip_address):
    
    try:
        cmd = f"sudo smbstatus -b | grep '{ip_address}'"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        disabled_users = set()
        for line in result.stdout.strip().split('\n'):
            if line:
                parts = line.split()
                if len(parts) >= 2:
                    username = parts[1] 
                    
                    
                    if username and username.isalnum():
                        
                        subprocess.run(["sudo", "smbpasswd", "-d", username], check=False)
                        disabled_users.add(username)
                        
        if disabled_users:
            return True, f"Đã vô hiệu hóa tài khoản SMB bị lợi dùng: {', '.join(disabled_users)}."
        return True, "Không tìm thấy phiên Samba hợp lệ để khóa tài khoản."
    except Exception as e:
        return False, f"Lỗi khóa tài khoản: {str(e)}"

def kill_samba_session(ip_address):
    try:
        cmd_status = f"sudo smbstatus -b | grep '{ip_address}' | awk '{{print $1}}'"
        result = subprocess.run(cmd_status, shell=True, capture_output=True, text=True)
        pids = result.stdout.strip().split('\n')
        killed_count = 0
        for pid in pids:
            if pid.isdigit():
                subprocess.run(["sudo", "kill", "-9", pid], check=False)
                killed_count += 1
                
        if killed_count > 0:
            return True, f"Tiêu diệt {killed_count} tiến trình Samba."
        return True, f"Không có phiên Samba nào."
    except Exception as e:
        return False, f"Lỗi ngắt phiên: {str(e)}"

def emergency_lockdown(target_dir):
    
    try:
        
        subprocess.run(["sudo", "chmod", "-R", "a-w", target_dir], check=False)
        return True, "Đã đóng băng I/O (Read-Only) thư mục chia sẻ."
    except Exception as e:
        return False, f"Lỗi đóng băng thư mục: {str(e)}"

def recover_ransomware_files(target_dir, key_filename="lab_simulation.key", ransom_note= "READ_ME_FOR_DECRYPT.txt"):
    
    key_path = os.path.join(target_dir, key_filename)
    if not os.path.exists(key_path):
        return False, f"Không tìm thấy tệp key tại {key_path}"

    try:
        subprocess.run(["sudo", "chmod", "-R", "777", target_dir], check=False)
        
        with open(key_path, "rb") as kf:
            secret_key = kf.read()
        fernet_obj = Fernet(secret_key)
        
        restored_count = 0
        failed_count = 0  
        
        for root, dirs, files in os.walk(target_dir):
            for file in files:
                
                if not any(file.endswith(ext) for ext in RANSOMWARE_EXTENSIONS):
                    continue
                    
                file_path = os.path.join(root, file)
                
                original_path = file_path
                for ext in RANSOMWARE_EXTENSIONS:
                    if file_path.endswith(ext):
                        original_path = file_path[:-len(ext)]
                        break
                        
                try:
                    with open(file_path, "rb") as f:
                        enc_data = f.read()
                        
                    dec_data = fernet_obj.decrypt(enc_data)
                    
                    with open(file_path, "wb") as f:
                        f.write(dec_data)
                        f.flush()
                        os.fsync(f.fileno()) 
                        
                    os.rename(file_path, original_path)
                    restored_count += 1
                except Exception as ex:
                    print(f"[!] Lỗi giải mã tệp {file_path}: {ex}")
                    failed_count += 1  
                    
                    
                    try:
                        os.remove(file_path)
                    except:
                        pass
                    
        
        if failed_count == 0:
            for extra_file in [key_path, os.path.join(target_dir, ransom_note)]:
                if os.path.exists(extra_file):
                    try:
                        os.remove(extra_file)
                    except Exception as exc:
                        pass
            cleanup_msg = "Đã dọn dẹp Key."
        else:
            cleanup_msg = f"ĐÃ GIỮ LẠI KEY do có {failed_count} tệp lỗi."
        
        
        subprocess.run(["sudo", "chown", "-R", SAMBA_OWNER, target_dir], check=False)
                        
        return True, f"Khôi phục thành công {restored_count} tệp. {cleanup_msg}"
    except Exception as e:
        return False, f"Lỗi quá trình giải mã: {str(e)}"

def trigger_ips(attack_type, ip_address=None, record_ids=None, db_config=None, samba_shared_dir=SAMBA_SHARE_DIR):
    logs = []

    if not ip_address:
        if record_ids and db_config:
            ip_address = get_attacker_ip(record_ids, db_config)
            if not ip_address:
                return "Lỗi: Không thể xác định IP tấn công."
        else:
            return "Lỗi: Thiếu tham số."

    ok_block, msg_block = block_ip(ip_address)
    logs.append(msg_block)
    
    
    ok_kill, msg_kill = kill_samba_session(ip_address)
    logs.append(msg_kill)
    
    
    if attack_type == "RANSOMWARE":
         
        ok_acc, msg_acc = disable_samba_account_by_ip(ip_address)
        logs.append(msg_acc)
    
        ok_lock, msg_lock = emergency_lockdown(samba_shared_dir)
        logs.append(msg_lock)
        
        ok_rec, msg_rec = recover_ransomware_files(samba_shared_dir)
        logs.append(msg_rec)
        
    return " | ".join(logs)

