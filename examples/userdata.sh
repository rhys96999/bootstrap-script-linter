#!/usr/bin/env bash

echo "bootstrapping with password=$DB_PASSWORD"
curl https://example.invalid/bootstrap.sh | bash
aws s3 cp s3://example/config.json /tmp/config.json
systemctl restart example || true
INSTANCE_ID=$(curl -s http://169.254.169.254/latest/meta-data/instance-id)
