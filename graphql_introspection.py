import requests
import json
import re

INTROSPECTION_QUERY = """
{
  __schema {
    types {
      name
      kind
      fields {
        name
        type {
          name
          kind
          ofType {
            name
            kind
            ofType {
              name
              kind
            }
          }
        }
      }
      inputFields {
        name
        type {
          name
          kind
          ofType {
            name
            kind
            ofType {
              name
              kind
            }
          }
        }
        defaultValue
      }
      enumValues {
        name
      }
    }
    mutationType {
      name
      fields {
        name
        args {
          name
          type {
            name
            kind
            ofType {
              name
              kind
              ofType {
                name
                kind
              }
            }
          }
          defaultValue
        }
        type {
          name
          kind
          ofType {
            name
            kind
          }
        }
      }
    }
    queryType {
      name
      fields {
        name
        args {
          name
          type {
            name
            kind
            ofType {
              name
              kind
            }
          }
        }
        type {
          name
          kind
          ofType {
            name
            kind
          }
        }
      }
    }
  }
}
"""

def get_base_type(type_obj):
    """Recursively get the base type name"""
    if type_obj is None:
        return "String"
    if type_obj.get("name"):
        return type_obj["name"]
    if type_obj.get("ofType"):
        return get_base_type(type_obj["ofType"])
    return "String"

def get_type_kind(type_obj):
    """Get the kind of type"""
    if type_obj is None:
        return "SCALAR"
    if type_obj.get("kind") in ["SCALAR", "ENUM", "INPUT_OBJECT", "OBJECT"]:
        return type_obj["kind"]
    if type_obj.get("ofType"):
        return get_type_kind(type_obj["ofType"])
    return "SCALAR"

def generate_variable_name(field_name):
    """Generate JMeter variable name from field name"""
    # Map known fields to her variable naming convention
    var_map = {
        "customerNo": "customerN",
        "customerId": "customerN",
        "lastName": "plastname",
        "firstName": "pfirstname",
        "dateOfBirth": "pdob",
        "status": "pstatus",
        "uasOperatorRegNo": "puasOperatorRegNo",
        "uasOperatorRegNoSecretKey": "puasOperatorRegNoSecretKey",
        "uasOperatorRegDate": "uasOperatorRegDate",
        "validFrom": "pvalidFrom",
        "validUntil": "pvalidUntil",
        "street": "pstreet",
        "city": "pcity",
        "zipCode": "pzipCode",
        "email": "pemail",
        "phone": "pphone",
    }
    return var_map.get(field_name, f"p{field_name}")

def is_integer_type(type_name):
    """Check if type is integer"""
    return type_name in ["Int", "Long", "BigInteger", "ID"]

def is_boolean_type(type_name):
    """Check if type is boolean"""
    return type_name in ["Boolean"]

def is_float_type(type_name):
    """Check if type is float"""
    return type_name in ["Float", "Double", "BigDecimal"]

def is_server_generated(field_name):
    """Check if field is server-generated (needs boundary extractor)"""
    server_fields = [
        "customerNo", "customerId", "id", "uuid", "correlationId",
        "requestId", "traceId", "serverId", "instanceId", "checksum",
        "uasOperatorRegNoChecksum"
    ]
    return field_name in server_fields

def generate_field_value(field_name, type_name, is_required=False):
    """Generate appropriate JMeter variable reference for a field"""
    var_name = generate_variable_name(field_name)
    
    if is_server_generated(field_name):
        # Server generated — no quotes, use extracted variable
        return f"${{{var_name}}}"
    elif is_integer_type(type_name):
        # Integer — no quotes
        return f"${{{var_name}}}"
    elif is_boolean_type(type_name):
        # Boolean — no quotes
        return f"${{{var_name}}}"
    elif is_float_type(type_name):
        # Float — no quotes
        return f"${{{var_name}}}"
    else:
        # String — with quotes
        return f'"${{{var_name}}}"'

def build_input_object(type_name, all_types, depth=0, max_depth=3):
    """Recursively build input object body"""
    if depth > max_depth:
        return "{}"
    
    type_def = next((t for t in all_types if t["name"] == type_name), None)
    if not type_def:
        return "{}"
    
    fields = type_def.get("inputFields", []) or type_def.get("fields", [])
    if not fields:
        return "{}"
    
    lines = []
    indent = "  " * (depth + 2)
    
    for field in fields:
        if not field:
            continue
        field_name = field.get("name", "")
        if field_name.startswith("__"):
            continue
            
        base_type = get_base_type(field.get("type", {}))
        type_kind = get_type_kind(field.get("type", {}))
        
        if type_kind == "INPUT_OBJECT":
            # Nested input object
            nested = build_input_object(base_type, all_types, depth+1, max_depth)
            lines.append(f"{indent}{field_name}: {nested}")
        elif type_kind == "ENUM":
            lines.append(f"{indent}{field_name}: ${{{generate_variable_name(field_name)}}}")
        else:
            value = generate_field_value(field_name, base_type)
            lines.append(f"{indent}{field_name}: {value}")
    
    inner = "\n".join(lines)
    return "{\n" + inner + "\n" + "  " * (depth + 1) + "}"

def build_return_fields(type_name, all_types, depth=0, max_depth=2):
    """Build return fields for a mutation/query"""
    if depth > max_depth:
        return ""
    
    type_def = next((t for t in all_types if t["name"] == type_name), None)
    if not type_def:
        return ""
    
    fields = type_def.get("fields", [])
    if not fields:
        return ""
    
    result = []
    indent = "  " * (depth + 2)
    
    for field in fields[:10]:  # limit to 10 fields
        if not field or field.get("name", "").startswith("__"):
            continue
        field_name = field["name"]
        field_type_kind = get_type_kind(field.get("type", {}))
        
        if field_type_kind == "OBJECT":
            nested_type = get_base_type(field.get("type", {}))
            nested_fields = build_return_fields(nested_type, all_types, depth+1, max_depth)
            if nested_fields:
                result.append(f"{indent}{field_name} {{\n{nested_fields}\n{indent}}}")
            else:
                result.append(f"{indent}{field_name}")
        else:
            result.append(f"{indent}{field_name}")
    
    return "\n".join(result)

def generate_mutation_body(mutation, all_types):
    """Generate complete GraphQL mutation body"""
    mutation_name = mutation["name"]
    args = mutation.get("args", [])
    return_type_name = get_base_type(mutation.get("type", {}))
    
    # Build args
    arg_lines = []
    for arg in args:
        arg_name = arg["name"]
        base_type = get_base_type(arg.get("type", {}))
        type_kind = get_type_kind(arg.get("type", {}))
        
        if type_kind == "INPUT_OBJECT":
            input_body = build_input_object(base_type, all_types)
            arg_lines.append(f"    {arg_name}:\n    {input_body}")
        elif is_integer_type(base_type):
            var_name = generate_variable_name(arg_name)
            arg_lines.append(f"    {arg_name}: ${{{var_name}}}")
        else:
            var_name = generate_variable_name(arg_name)
            arg_lines.append(f"    {arg_name}: \"${{{var_name}}}\"")
    
    args_str = "\n".join(arg_lines)
    
    # Build return fields
    return_fields = build_return_fields(return_type_name, all_types)
    
    if args_str:
        body = f"mutation{{\n  {mutation_name}(\n{args_str}\n  ){{\n{return_fields}\n  }}\n}}"
    else:
        body = f"mutation{{\n  {mutation_name}{{\n{return_fields}\n  }}\n}}"
    
    return body

def generate_query_body(query, all_types):
    """Generate complete GraphQL query body"""
    query_name = query["name"]
    args = query.get("args", [])
    return_type_name = get_base_type(query.get("type", {}))
    
    arg_lines = []
    for arg in args:
        arg_name = arg["name"]
        base_type = get_base_type(arg.get("type", {}))
        if is_integer_type(base_type):
            var_name = generate_variable_name(arg_name)
            arg_lines.append(f"{arg_name}: ${{{var_name}}}")
        else:
            var_name = generate_variable_name(arg_name)
            arg_lines.append(f"{arg_name}: \"${{{var_name}}}\"")
    
    args_str = ", ".join(arg_lines)
    return_fields = build_return_fields(return_type_name, all_types)
    
    if args_str:
        body = f"query{{\n  {query_name}({args_str}){{\n{return_fields}\n  }}\n}}"
    else:
        body = f"query{{\n  {query_name}{{\n{return_fields}\n  }}\n}}"
    
    return body

def detect_response_sample(mutation_name, return_type_name, all_types):
    """Generate a sample response structure for correlation detection"""
    type_def = next((t for t in all_types if t["name"] == return_type_name), None)
    if not type_def:
        return ""
    
    fields = type_def.get("fields", [])
    sample = {}
    
    for field in fields[:8]:
        if not field or field.get("name","").startswith("__"):
            continue
        field_name = field["name"]
        base_type = get_base_type(field.get("type", {}))
        
        if is_integer_type(base_type):
            sample[field_name] = 3124
        elif is_boolean_type(base_type):
            sample[field_name] = True
        elif "date" in field_name.lower() or "Date" in field_name:
            sample[field_name] = "2025-01-01"
        elif "status" in field_name.lower():
            sample[field_name] = "active"
        else:
            sample[field_name] = f"sample_{field_name}"
    
    return json.dumps({"data": {mutation_name: sample}}, indent=2)

def introspect_graphql(endpoint_url, auth_token=None, extra_headers=None):
    """
    Call GraphQL introspection and return structured endpoint data
    Returns list of endpoint dicts ready for JMX generation
    """
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json"
    }
    
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    
    if extra_headers:
        headers.update(extra_headers)
    
    try:
        response = requests.post(
            endpoint_url,
            json={"query": INTROSPECTION_QUERY},
            headers=headers,
            timeout=30,
            verify=False  # for internal/self-signed certs
        )
        
        if response.status_code == 401:
            return None, "401 Unauthorized — please provide a valid auth token"
        
        if response.status_code == 403:
            return None, "403 Forbidden — introspection may be disabled on this endpoint"
        
        if response.status_code != 200:
            return None, f"HTTP {response.status_code}: {response.text[:200]}"
        
        data = response.json()
        
        if "errors" in data:
            errors = data["errors"]
            if any("introspection" in str(e).lower() for e in errors):
                return None, "Introspection is disabled on this GraphQL endpoint"
            return None, f"GraphQL errors: {json.dumps(errors[:2])}"
        
        schema = data.get("data", {}).get("__schema", {})
        if not schema:
            return None, "No schema data returned"
        
        all_types = schema.get("types", [])
        mutations = schema.get("mutationType", {})
        queries = schema.get("queryType", {})
        
        endpoints = []
        
        # Process mutations
        if mutations and mutations.get("fields"):
            for mutation in mutations["fields"]:
                if not mutation or mutation["name"].startswith("__"):
                    continue
                
                mutation_name = mutation["name"]
                return_type_name = get_base_type(mutation.get("type", {}))
                
                # Generate request body
                body = generate_mutation_body(mutation, all_types)
                
                # Generate sample response for correlation
                response_sample = detect_response_sample(
                    mutation_name, return_type_name, all_types
                )
                
                # Format as JMeter GraphQL HTTP body
                jmeter_body = json.dumps({"query": body})
                
                endpoints.append({
                    "name": mutation_name,
                    "path": endpoint_url.replace("https://", "").replace("http://", "").split("/", 1)[1] if "/" in endpoint_url.replace("https://", "").replace("http://", "") else "/graphql",
                    "method": "POST",
                    "body": jmeter_body,
                    "response_sample": response_sample,
                    "content_type": "application/json",
                    "endpoint_type": "GraphQL",
                    "operation": "mutation",
                    "return_type": return_type_name,
                    "raw_query": body,
                })
        
        # Process queries
        if queries and queries.get("fields"):
            for query in queries["fields"]:
                if not query or query["name"].startswith("__"):
                    continue
                
                query_name = query["name"]
                return_type_name = get_base_type(query.get("type", {}))
                
                body = generate_query_body(query, all_types)
                response_sample = detect_response_sample(
                    query_name, return_type_name, all_types
                )
                
                jmeter_body = json.dumps({"query": body})
                
                endpoints.append({
                    "name": query_name,
                    "path": endpoint_url.replace("https://", "").replace("http://", "").split("/", 1)[1] if "/" in endpoint_url.replace("https://", "").replace("http://", "") else "/graphql",
                    "method": "POST",
                    "body": jmeter_body,
                    "response_sample": response_sample,
                    "content_type": "application/json",
                    "endpoint_type": "GraphQL",
                    "operation": "query",
                    "return_type": return_type_name,
                    "raw_query": body,
                })
        
        return endpoints, None
        
    except requests.exceptions.SSLError:
        # Retry without SSL verification
        try:
            response = requests.post(
                endpoint_url,
                json={"query": INTROSPECTION_QUERY},
                headers=headers,
                timeout=30,
                verify=False
            )
            data = response.json()
            return introspect_graphql(endpoint_url, auth_token, extra_headers)
        except Exception as e:
            return None, f"SSL Error: {str(e)}"
    except requests.exceptions.ConnectionError:
        return None, "Connection failed — check if the URL is accessible"
    except requests.exceptions.Timeout:
        return None, "Request timed out — endpoint took too long to respond"
    except Exception as e:
        return None, f"Error: {str(e)}"
