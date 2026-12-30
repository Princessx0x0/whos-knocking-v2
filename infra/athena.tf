# Athena reads the logs straight from S3. No servers, no database to run:
# you pay per byte scanned, so the workgroup caps every query at 1 GB.

resource "aws_athena_workgroup" "wk2" {
  name          = "wk2"
  force_destroy = true

  configuration {
    enforce_workgroup_configuration    = true # clients can't override output/encryption
    publish_cloudwatch_metrics_enabled = true
    bytes_scanned_cutoff_per_query     = 1073741824 # 1 GB cost guardrail

    result_configuration {
      output_location = "s3://${aws_s3_bucket.logs.bucket}/athena-results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
}

resource "aws_glue_catalog_database" "wk2" {
  name        = "wk2"
  description = "Who's Knocking v2 decoy logs"
}

# Caddy JSON access logs: caddy/access/dt=YYYY-MM-DD/*.json.gz
# Partition projection = Athena works out the dt folders itself (no crawler).
resource "aws_glue_catalog_table" "caddy_access" {
  name          = "caddy_access"
  database_name = aws_glue_catalog_database.wk2.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "classification"              = "json"
    "projection.enabled"          = "true"
    "projection.dt.type"          = "date"
    "projection.dt.format"        = "yyyy-MM-dd"
    "projection.dt.range"         = "2026-12-01,NOW"
    "projection.dt.interval"      = "1"
    "projection.dt.interval.unit" = "DAYS"
    "storage.location.template"   = "s3://${aws_s3_bucket.logs.bucket}/caddy/access/dt=$${dt}/"
  }

  partition_keys {
    name = "dt"
    type = "string"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.logs.bucket}/caddy/access/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
      parameters = {
        "ignore.malformed.json" = "true" # attackers send garbage; one bad line must not break a query
      }
    }

    columns {
      name = "level"
      type = "string"
    }
    columns {
      name = "ts"
      type = "double"
    }
    columns {
      name = "msg"
      type = "string"
    }
    columns {
      name = "request"
      type = "struct<remote_ip:string,remote_port:string,client_ip:string,proto:string,method:string,host:string,uri:string,headers:map<string,array<string>>,tls:struct<resumed:boolean,version:int,cipher_suite:int,proto:string,server_name:string>>"
    }
    columns {
      name = "bytes_read"
      type = "bigint"
    }
    columns {
      name = "duration"
      type = "double"
    }
    columns {
      name = "size"
      type = "bigint"
    }
    columns {
      name = "status"
      type = "int"
    }
  }
}

# VPC flow logs (Parquet, Hive-style hourly folders).
resource "aws_glue_catalog_table" "flow_logs" {
  name          = "flow_logs"
  database_name = aws_glue_catalog_database.wk2.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "classification"            = "parquet"
    "projection.enabled"        = "true"
    "projection.year.type"      = "integer"
    "projection.year.range"     = "2026,2027"
    "projection.month.type"     = "integer"
    "projection.month.range"    = "1,12"
    "projection.month.digits"   = "2"
    "projection.day.type"       = "integer"
    "projection.day.range"      = "1,31"
    "projection.day.digits"     = "2"
    "projection.hour.type"      = "integer"
    "projection.hour.range"     = "0,23"
    "projection.hour.digits"    = "2"
    "storage.location.template" = "s3://${aws_s3_bucket.logs.bucket}/flow-logs/AWSLogs/aws-account-id=${data.aws_caller_identity.me.account_id}/aws-service=vpcflowlogs/aws-region=${var.region}/year=$${year}/month=$${month}/day=$${day}/hour=$${hour}/"
  }

  partition_keys {
    name = "year"
    type = "string"
  }
  partition_keys {
    name = "month"
    type = "string"
  }
  partition_keys {
    name = "day"
    type = "string"
  }
  partition_keys {
    name = "hour"
    type = "string"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.logs.bucket}/flow-logs/AWSLogs/"
    input_format  = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat"

    ser_de_info {
      serialization_library = "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe"
    }

    columns {
      name = "version"
      type = "int"
    }
    columns {
      name = "account_id"
      type = "string"
    }
    columns {
      name = "interface_id"
      type = "string"
    }
    columns {
      name = "srcaddr"
      type = "string"
    }
    columns {
      name = "dstaddr"
      type = "string"
    }
    columns {
      name = "srcport"
      type = "int"
    }
    columns {
      name = "dstport"
      type = "int"
    }
    columns {
      name = "protocol"
      type = "bigint"
    }
    columns {
      name = "packets"
      type = "bigint"
    }
    columns {
      name = "bytes"
      type = "bigint"
    }
    columns {
      name = "start"
      type = "bigint"
    }
    columns {
      name = "end"
      type = "bigint"
    }
    columns {
      name = "action"
      type = "string"
    }
    columns {
      name = "log_status"
      type = "string"
    }
  }
}

# ---------- Saved queries (visible in the Athena console; the agent runs these) ----------
resource "aws_athena_named_query" "top_sources_24h" {
  name      = "wk2_top_sources_24h"
  workgroup = aws_athena_workgroup.wk2.id
  database  = aws_glue_catalog_database.wk2.name
  query     = <<-SQL
    SELECT request.remote_ip AS ip,
           count(*) AS hits,
           count(DISTINCT request.uri) AS distinct_paths,
           arbitrary(element_at(element_at(request.headers, 'User-Agent'), 1)) AS sample_user_agent,
           to_iso8601(from_unixtime(min(ts))) AS first_seen,
           to_iso8601(from_unixtime(max(ts))) AS last_seen
    FROM wk2.caddy_access
    WHERE dt >= date_format(current_date - interval '1' day, '%Y-%m-%d')
    GROUP BY 1
    ORDER BY hits DESC
    LIMIT 25
  SQL
}

resource "aws_athena_named_query" "paths_hunted_24h" {
  name      = "wk2_paths_hunted_24h"
  workgroup = aws_athena_workgroup.wk2.id
  database  = aws_glue_catalog_database.wk2.name
  query     = <<-SQL
    SELECT request.uri AS path,
           count(*) AS hits,
           count(DISTINCT request.remote_ip) AS distinct_ips,
           arbitrary(status) AS status
    FROM wk2.caddy_access
    WHERE dt >= date_format(current_date - interval '1' day, '%Y-%m-%d')
    GROUP BY 1
    ORDER BY hits DESC
    LIMIT 50
  SQL
}

resource "aws_athena_named_query" "ports_tried_24h" {
  name      = "wk2_ports_tried_24h"
  workgroup = aws_athena_workgroup.wk2.id
  database  = aws_glue_catalog_database.wk2.name
  query     = <<-SQL
    SELECT dstport,
           count(*) AS attempts,
           count(DISTINCT srcaddr) AS distinct_sources
    FROM wk2.flow_logs
    WHERE action = 'REJECT'
      AND srcaddr NOT LIKE '10.42.%'
      AND concat(year, '-', month, '-', day) >= date_format(current_date - interval '1' day, '%Y-%m-%d')
    GROUP BY 1
    ORDER BY attempts DESC
    LIMIT 25
  SQL
}
