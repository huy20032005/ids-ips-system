CREATE TABLE ids_agents (
    agent_id BIGSERIAL PRIMARY KEY,
    agent_name VARCHAR(100) NOT NULL,
    hostname VARCHAR(255),
    host_ip INET,
    interface_name VARCHAR(100),
    watch_path TEXT,
    window_seconds DOUBLE PRECISION,
    status VARCHAR(20) DEFAULT 'INACTIVE' 
);

CREATE TABLE agent_records (
    record_id BIGSERIAL PRIMARY KEY,
    agent_id BIGINT DEFAULT 1 REFERENCES ids_agents(agent_id) ON DELETE SET NULL,
    timestamp_utc TIMESTAMPTZ,
    window_id BIGINT,
    
    protocol VARCHAR(16),
    src_ip INET,
    src_port INTEGER,
    dst_ip INET,
    dst_port INTEGER,
    duration_sec DOUBLE PRECISION,
    total_packets BIGINT,
    total_bytes BIGINT,
    fwd_packets BIGINT,
    bwd_packets BIGINT,
    fwd_bytes BIGINT,
    bwd_bytes BIGINT,
    packet_rate DOUBLE PRECISION,
    byte_rate DOUBLE PRECISION,
    avg_packet_size DOUBLE PRECISION,
    std_packet_size DOUBLE PRECISION,
    min_packet_size INTEGER,
    max_packet_size INTEGER,
    mean_iat_sec DOUBLE PRECISION,
    std_iat_sec DOUBLE PRECISION,
    max_iat_sec DOUBLE PRECISION,
   
    syn_count BIGINT,
    ack_count BIGINT,
    rst_count BIGINT,
    fin_count BIGINT,
    psh_count BIGINT,
    syn_rate DOUBLE PRECISION,
    ack_rate DOUBLE PRECISION,
    rst_rate DOUBLE PRECISION,
    
   
    fwd_bwd_packet_ratio DOUBLE PRECISION,
    fwd_bwd_byte_ratio DOUBLE PRECISION,
    unique_dst_ports BIGINT,
    unique_dst_ips BIGINT,
    
    net_smb_req_count BIGINT,
    net_smb_auth_fails BIGINT,
    net_smb_create_count BIGINT,
    net_smb_read_count BIGINT,
    net_smb_write_count BIGINT,
    net_smb_delete_count BIGINT,
    net_smb_write_read_ratio DOUBLE PRECISION,
    net_entropy_avg DOUBLE PRECISION,
    net_suspicious_ext_count BIGINT,
    
    fs_read_count BIGINT,
    fs_created_count BIGINT,
    fs_modified_count BIGINT,
    fs_deleted_count BIGINT,
    fs_moved_count BIGINT,
    fs_total_operations BIGINT,
    fs_modify_ratio DOUBLE PRECISION,
    fs_delete_rename_ratio DOUBLE PRECISION,
    fs_suspicious_ext_ratio DOUBLE PRECISION,
    fs_suspicious_ext_count BIGINT,
    fs_unknown_ext_count BIGINT,
    fs_unique_files BIGINT,
    fs_unique_extensions BIGINT,
    fs_max_events_in_3sec BIGINT,
    fs_avg_created_file_size DOUBLE PRECISION,
    
    host_cpu_percent DOUBLE PRECISION,
    host_memory_percent DOUBLE PRECISION,
    host_smb_active_sessions BIGINT,
    host_smb_process_count BIGINT,
    is_processed BOOLEAN DEFAULT false
);


CREATE TABLE ai_detections (
    detection_id BIGSERIAL PRIMARY KEY,
    record_id BIGINT REFERENCES agent_records(record_id) ON DELETE CASCADE,
    predicted_label_id SMALLINT,
    predicted_label VARCHAR(32),
    confidence_score DOUBLE PRECISION,
    detected_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);


CREATE TABLE alerts (
    alert_id BIGSERIAL PRIMARY KEY,
    detection_id BIGINT REFERENCES ai_detections(detection_id) ON DELETE CASCADE,
    title VARCHAR(500),
    details JSONB,
    severity VARCHAR(20),
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE ai_detections
    ADD CONSTRAINT uq_ai_detections_record_id UNIQUE (record_id);

ALTER TABLE alerts
    ADD CONSTRAINT uq_alerts_detection_id UNIQUE (detection_id);

CREATE TABLE users (
    user_id BIGSERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    email VARCHAR(100),
    role VARCHAR(30), 
    status VARCHAR(20) 
);