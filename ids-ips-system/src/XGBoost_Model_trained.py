import joblib
import psycopg2
from psycopg2.extras import execute_values
import pandas as pd
import numpy as np
from collections import Counter
import os
import requests

from ips_module_v2 import trigger_ips
from telegram_notifier import trigger_telegram_alert
from config import DB_CONFIG, MODEL_PATH

FEATURE_COLUMNS = [
    "protocol", "dst_port", "duration_sec", "total_packets", "total_bytes", 
    "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes", "packet_rate", 
    "byte_rate", "avg_packet_size", "std_packet_size", "min_packet_size", 
    "max_packet_size", "mean_iat_sec", "std_iat_sec", "max_iat_sec", 
    "syn_count", "ack_count", "rst_count", "fin_count", "psh_count", 
    "syn_rate", "ack_rate", "rst_rate", "fwd_bwd_packet_ratio", "fwd_bwd_byte_ratio", 
    "unique_dst_ports", "unique_dst_ips", "net_smb_req_count", "net_smb_auth_fails", 
    "net_smb_create_count", "net_smb_read_count", "net_smb_write_count", "net_smb_delete_count", 
    "net_smb_write_read_ratio", "net_entropy_avg", "net_suspicious_ext_count", "fs_read_count", 
    "fs_created_count", "fs_modified_count", "fs_deleted_count", "fs_moved_count", 
    "fs_total_operations", "fs_modify_ratio", "fs_delete_rename_ratio", "fs_suspicious_ext_ratio", 
    "fs_suspicious_ext_count", "fs_unknown_ext_count", "fs_unique_files", "fs_unique_extensions", 
    "fs_max_events_in_3sec", "fs_avg_created_file_size", "host_cpu_percent", "host_memory_percent", 
    "host_smb_active_sessions", "host_smb_process_count"
]

LABEL_MAP = {
    0: "BENIGN",
    1: "BRUTE_FORCE",
    2: "RANSOMWARE",
    3: "UDP_FLOOD",
    4: "SMB_SESSION_FLOOD"
}


def is_valid_attacker_ip(src_ip):
    
    if not src_ip or src_ip in ["127.0.0.1", "local"]:
        return False
    return True

def is_ip_blocked_in_iptables(src_ip):
    
    return False

def is_ip_blocked_in_bpf(src_ip):
    
    return False

def is_recent_alert_exists(cursor, attack_type, cooldown_minutes=1):
    query = """
        SELECT COUNT(*) 
        FROM alerts 
        WHERE title LIKE %s 
          AND created_at >= NOW() - INTERVAL '%s minutes';
    """
    
    search_pattern = f"%{attack_type}%"
    cursor.execute(query, (search_pattern, cooldown_minutes))
    count = cursor.fetchone()[0]
    return count > 0



def load_rf_model_from_pkl(pkl_path):
    if not os.path.exists(pkl_path):
        raise FileNotFoundError(f"Không tìm thấy tệp mô hình tại: {pkl_path}")

    try:
        loaded_obj = joblib.load(pkl_path)
    except Exception as e:
        raise RuntimeError(
            f"Lỗi khi đọc tệp mô hình với joblib từ '{pkl_path}': {e}"
        )
  
    if isinstance(loaded_obj, dict):
        if "model" in loaded_obj:
            return loaded_obj["model"]
        else:
            raise KeyError(
                f"Tệp dictionary không chứa khóa 'model'"
                f" {list(loaded_obj.keys())}"
            )

    return loaded_obj

def encode_protocol(df):
    protocol_map = {
        'TCP': 0, 'UDP': 1, 'HOST_ONLY': 2, 'ICMP': 3, 'HOPOPT': 4, 
        'IPv6': 5, 'GRE': 6, 'ESP': 7, 'AH': 8
    }
    df['protocol'] = df['protocol'].astype(str).str.strip().str.upper().map(protocol_map).fillna(255).astype(int)
    return df

def process_detection_batch(pkl_model_path, batch_size=2000):
    model = load_rf_model_from_pkl(pkl_model_path)
    conn = psycopg2.connect(**DB_CONFIG)
    cur = conn.cursor()
    
    try:
        columns_sql = ", ".join(FEATURE_COLUMNS)
        query = f"""
            SELECT record_id, src_ip, {columns_sql}
            FROM agent_records
            WHERE record_id NOT IN (SELECT record_id FROM ai_detections)
              AND (is_processed IS NULL OR is_processed = false)
            ORDER BY timestamp_utc ASC
            LIMIT {batch_size};
        """
        cur.execute(query)
        rows = cur.fetchall()
        
        if not rows:
            print("Không có bản ghi mới để xử lý.")
            return

        record_ids = [row[0] for row in rows]
        src_ips = [row[1] for row in rows]
        feature_data = [row[2:] for row in rows]
        
        df = pd.DataFrame(feature_data, columns=FEATURE_COLUMNS)
        df = encode_protocol(df)
        
        predictions = model.predict(df)
        probabilities = model.predict_proba(df)
        
        insert_detections_data = []
        
        
        for i in range(len(record_ids)):
            rid = record_ids[i]
            src_ip = src_ips[i]
            pred_id = int(predictions[i])
            probs = probabilities[i]
            conf_score = float(np.max(probs))
            
            susp_ext = df.at[i, 'fs_suspicious_ext_count']
            
            
            if is_valid_attacker_ip(src_ip) and (is_ip_blocked_in_iptables(src_ip) or is_ip_blocked_in_bpf(src_ip)) and susp_ext == 0:
                
                continue
                
            if not is_valid_attacker_ip(src_ip) and susp_ext == 0:
                pred_id = 0
                
            label_name = LABEL_MAP.get(pred_id, "UNKNOWN")
            insert_detections_data.append((rid, pred_id, label_name, conf_score))

        if not insert_detections_data:
            update_records(cur, record_ids)
            conn.commit()
            print(f"Toàn bộ {len(record_ids)} bản ghi bị lọc bỏ (đã chặn từ trước). Cập nhật thành công.")
            return

        insert_detections_query = """
            INSERT INTO ai_detections (record_id, predicted_label_id, predicted_label, confidence_score, detected_at)
            VALUES %s
            ON CONFLICT (record_id) DO NOTHING
            RETURNING detection_id, predicted_label, confidence_score, record_id;
        """
        template_det = "(%s, %s, %s, %s, CURRENT_TIMESTAMP)"
        
        inserted_rows = execute_values(
            cur, 
            insert_detections_query, 
            insert_detections_data, 
            template=template_det, 
            fetch=True
        )
        
        if inserted_rows:
            total_records = len(inserted_rows)
            label_counts = Counter(row[1] for row in inserted_rows)
            
            benign_count = label_counts.get("BENIGN", 0)
            total_attacks = total_records - benign_count
            
            insert_alerts_data = []
            
            if total_attacks > 0:
                attack_labels = {k: v for k, v in label_counts.items() if k != "BENIGN"}
                dominant_attack = max(attack_labels, key=attack_labels.get)
                attack_count = attack_labels[dominant_attack]
                
                max_conf = max(row[2] for row in inserted_rows if row[1] == dominant_attack)
                conf_percent = f"{max_conf * 100:.1f}%"
                rep_id = next(row[0] for row in inserted_rows if row[1] == dominant_attack and row[2] == max_conf)
                
                threshold = 20 if dominant_attack in ["UDP_FLOOD", "SMB_SESSION_FLOOD"] else 3
                
                if attack_count >= threshold:
                    
                    if is_recent_alert_exists(cur, dominant_attack, cooldown_minutes=1):
                        print(f"[*] Bỏ qua cảnh báo lặp cho {dominant_attack}.")
                    else:
                        malicious_record_ids = [row[3] for row in inserted_rows if row[1] == dominant_attack]
                        
                        ips_log = trigger_ips(
                            attack_type=dominant_attack,
                            record_ids=malicious_record_ids,
                            db_config=DB_CONFIG
                        )
                        
                        trigger_telegram_alert()
                        
                        if max_conf > 0.85:
                            severity = "CRITICAL"
                        elif max_conf >= 0.60:
                            severity = "HIGH"
                        elif max_conf >= 0.40:
                            severity = "MEDIUM"
                        else:
                            severity = "LOW"
                        title = f"[ALERT] - PHÁT HIỆN TẤN CÔNG! Kiểu tấn công: {dominant_attack} (Độ tin cậy: {conf_percent}) - IPS: {ips_log}"
                        
                        if len(title) > 495:
                            title = title[:495] + "..."
                        insert_alerts_data.append((rep_id, title, severity))
                else:
                    benign_confs = [row[2] for row in inserted_rows if row[1] == "BENIGN"]
                    if benign_confs:
                        max_conf = max(benign_confs)
                        benign_conf_percent = f"{max_conf * 100:.1f}%"
                    else:
                        max_conf = max(row[2] for row in inserted_rows)
                        benign_conf_percent = f"{max_conf * 100:.1f}%"
                    
                    title = f"[BENIGN] - Hệ thống hoạt động bình thường! (Độ tin cậy: {benign_conf_percent})"
                    rep_id_safe = inserted_rows[0][0]
                    insert_alerts_data.append((inserted_rows[0][0], title, "INFO"))
            else:
                max_benign_conf = max(row[2] for row in inserted_rows)
                benign_conf_percent = f"{max_benign_conf * 100:.1f}%"
                title = f"[BENIGN] - Hệ thống hoạt động bình thường! (Độ tin cậy: {benign_conf_percent})"
                rep_id_safe = inserted_rows[0][0]
                insert_alerts_data.append((rep_id_safe, title, "INFO"))
                
            insert_alerts_query = """
                INSERT INTO alerts (detection_id, title, severity, created_at)
                VALUES %s
            """
            execute_values(cur, insert_alerts_query, insert_alerts_data, template="(%s, %s ,%s, CURRENT_TIMESTAMP)")
            
        if record_ids:
            update_records(cur, record_ids)
            
        conn.commit()
        print(f"Đã xử lý {len(record_ids)} bản ghi và lưu trữ cảnh báo.")

    except Exception as e:
        conn.rollback()
        print(f"Lỗi trong quá trình xử lý: {e}")
    finally:
        cur.close()
        conn.close()

def update_records(cursor, record_ids):
    update_records_query = """
        UPDATE agent_records
        SET is_processed = true
        WHERE record_id IN %s;
    """
    cursor.execute(update_records_query, (tuple(record_ids),))

if __name__ == "__main__":
    process_detection_batch(pkl_model_path=MODEL_PATH, batch_size=2000)
