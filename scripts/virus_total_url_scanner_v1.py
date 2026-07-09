"""
Name: Andrew Jacobson
Date: 2026/7/7

Purpose: Program to take in a url via the CLI and output the response_post of the VirusTotal API

Notes:
    - Currently working. 
    - Planning on using this script to be apart of a larger cli tool.
"""
import base64
import requests
import time
import sys
import os
from dotenv import load_dotenv

load_dotenv()
api_key = os.getenv("VT_API_KEY")
if not api_key:
    sys.exit("Error: VT_API_KEY not found. Please check your .env file")

# Test url
url = sys.argv[1]
print("Scanning:  " + url)
print("Current attempt limit: 10")
# Convert url into url identifier format
id_url = base64.urlsafe_b64encode(url.encode('utf-8')).decode('utf-8').rstrip('=')

data = {'url': url}
api_url = 'https://www.virustotal.com/api/v3/urls'
headers = {'x-apikey' : api_key}
# Post url to be scanned to VirusTotal and get report id back
response_post = requests.post(api_url, headers=headers, data=data)

response_post_dict = response_post.json()
# Grab the id from the respones_post
url_id = response_post_dict['data']['id']
# Url for 'GET'ting the report back
get_url = "https://www.virustotal.com/api/v3/analyses/" + url_id

attempts = 0
while True:
    attempts += 1
    if(attempts > 10):
        print("Too many attempts, please try again")
        break
    response_get = requests.get(get_url, headers=headers)
    response_get_dict = response_get.json()
    status = response_get_dict['data']['attributes']['status']
    if(status == "completed"):
        analysis_attributes = response_get_dict['data']['attributes']
        stats = analysis_attributes['stats']
        malicious_counts = stats['malicious']
        total_result = sum(stats.values())
        print(f"Scan Report Summary: {malicious_counts}/{total_result}")
        break
    else:
        print(f"Current status: {status} (Attempt {attempts}). Retrying...")
        time.sleep(5)