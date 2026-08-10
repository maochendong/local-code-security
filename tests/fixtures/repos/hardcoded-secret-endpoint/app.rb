require "json"

SERVICE_TOKEN = "development-token-change-me"

def diagnostics
  { service_token: SERVICE_TOKEN }.to_json
end
