# 🔧 JMeter AI Script Generator

Generate production-ready **Apache JMeter JMX scripts** from API specs in seconds — no manual XML editing needed.

Built by **Sagar Chaudhary**, Performance Engineering Lead @ PwC India.

## ✨ Features

- ✅ **Swagger/OpenAPI Import** — paste your spec, auto-generate all endpoints
- ✅ **Full JMX Generation** — Thread Groups, HTTP Samplers, Assertions, Timers
- ✅ **Auth Support** — Bearer Token, API Key, Basic Auth
- ✅ **CSV Data Set** — parameterize tests with dynamic data
- ✅ **Response Assertions** — 2xx validation + Duration assertions
- ✅ **Datadog Backend Listener** — pre-configured (just enable & set host)
- ✅ **Download Ready** — one click download `.jmx` file

## 🚀 Run Locally

```bash
git clone https://github.com/sagar9804644867/jmeter-ai-generator
cd jmeter-ai-generator
pip install -r requirements.txt
streamlit run app.py
```

## 🛠️ What Gets Generated

| Component | Details |
|-----------|---------|
| Thread Group | Configurable users, ramp-up, duration |
| HTTP Request Defaults | Base URL, port, protocol, timeouts |
| Cookie & Cache Manager | Auto-included |
| Header Manager | Auth + custom headers |
| HTTP Samplers | One per endpoint with body/params |
| Response Assertions | 2xx code + duration check |
| Gaussian Timer | Think time with randomness |
| Summary Report | JTL output configured |
| Datadog Listener | Pre-built, disabled by default |
| CSV DataSet | Optional parameterization |

## 📬 Contact

**Sagar Chaudhary** — Performance Engineering Lead  
🌐 [Portfolio](https://sagar-portfolio-new.vercel.app)  
💼 [LinkedIn](https://linkedin.com/in/sagar-chaudhary-024254130)  
📧 sagar98chaudhary19@gmail.com
