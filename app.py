from flask import Flask, render_template, request, jsonify, url_for
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import os
from flask import redirect
from termcolor import colored
import requests
import subprocess
import json
import re
import socket
import urllib.parse
from time import sleep
from bs4 import BeautifulSoup
from dotenv import load_dotenv
from stem import CircStatus
from stem.control import Controller

load_dotenv()

def is_tor_available():
    """Return True if the Tor SOCKS proxy is reachable on 127.0.0.1:9050."""
    try:
        s = socket.create_connection(('127.0.0.1', 9050), timeout=2)
        s.close()
        return True
    except OSError:
        return False

# Really ignore this, I regret not deleting this - Hoodie
# os.system('curl --socks5 localhost:9050 --socks5-hostname localhost:9050 -s https://check.torproject.org/ | cat | grep -m 1 Congratulations | xargs')
# print("\n")
# os.system("echo 'hidden service ->' $(sudo cat /var/lib/tor/capNcook/hostname)")  # Linux-only

# Ensure domains.txt exists so features don't crash before first search
if not os.path.exists('domains.txt'):
    open('domains.txt', 'w').close()

app = Flask(__name__, static_url_path='/static', template_folder='templates')

def get_last_entry_exit_relay():
    entry_node = {}
    exit_node = {}

    if not is_tor_available():
        return entry_node, exit_node

    try:
        with Controller.from_port(port=9051) as controller:
            try:
                controller.authenticate()
                controller.signal("NEWNYM")

                last_circuit = None

                for circ in controller.get_circuits():
                    if circ.status != CircStatus.BUILT:
                        continue

                    last_circuit = circ

                if last_circuit:
                    # Extract information about the entry node
                    entry_fp, entry_nickname = last_circuit.path[0]
                    entry_desc = controller.get_network_status(entry_fp, None)
                    entry_address = entry_desc.address if entry_desc else 'unknown'

                    entry_node = {
                        "fingerprint": entry_fp,
                        "nickname": entry_nickname,
                        "address": entry_address
                    }

                    # Extract information about the exit node
                    exit_fp, exit_nickname = last_circuit.path[-1]
                    exit_desc = controller.get_network_status(exit_fp, None)
                    exit_address = exit_desc.address if exit_desc else 'unknown'

                    exit_node = {
                        "fingerprint": exit_fp,
                        "nickname": exit_nickname,
                        "address": exit_address
                    }

                    print(f"Circuit Information:")
                    print(f"Entry Node\n fingerprint: {entry_fp}\n nickname: {entry_nickname}\n address: {entry_address}")
                    print(f"Exit Node\n fingerprint: {exit_fp}\n nickname: {exit_nickname}\n address: {exit_address}")
                    print("=" * 50)

                    if entry_fp == exit_fp:
                        # Entry and exit nodes are the same, flush circuits and rebuild
                        print("Entry and exit nodes are the same. Rebuilding circuits...")
                        controller.signal("NEWNYM")
                        print("All circuits have been flushed and rebuilt!")

            except Exception as e:
                print(f"An error occurred: {e}")

    except Exception as e:
        print(f"Tor controller not available: {e}")

    return entry_node, exit_node

@app.route("/")
def index():
    tor_up = is_tor_available()
    entry_node, exit_node = get_last_entry_exit_relay() if tor_up else ({}, {})
    return render_template("index.html", entry_node=entry_node, exit_node=exit_node, tor_available=tor_up)

@app.route('/onion_check', methods=['GET', 'POST'])
def onion_check():

    if request.method == 'POST':
        # The "Run" button has been clicked; execute the backend code
        proxies = {
            'http': 'socks5h://127.0.0.1:9050',
            'https': 'socks5h://127.0.0.1:9050'
        }

        with open('domains.txt', 'r') as file:
            domains = file.readlines()

        results = []

        with ThreadPoolExecutor(max_workers=16) as executor:
            futures = []

            for url in domains:
                url = url.strip('\n')
                future = executor.submit(check_domain, url, proxies)
                futures.append(future)

            for future in as_completed(futures):
                result = future.result()
                results.append(result)

        return render_template("onion_check.html", results=results)
    
    else:
        # Display the form with the "Run" button
        return render_template("onion_check_form.html")

def check_domain(url, proxies):
    result = {}
    status = 'N/A'
    status_code = 'N/A'

    try:
        data = requests.get(url, proxies=proxies, timeout=15, allow_redirects=True)
    except:
        data = 'error'

    if data != 'error':
        status = 'Active'
        status_code = data.status_code
        response_time = round(data.elapsed.total_seconds(), 2)
        final_url = data.url
        soup = BeautifulSoup(data.text, 'html.parser')
        page_title = str(soup.title)
        page_title = page_title.replace('<title>', '')
        page_title = page_title.replace('</title>', '')
        meta_description = soup.find("meta", attrs={"name": "description"})
        page_description = meta_description.get("content") if meta_description else 'N/A'

        result['url'] = url
        result['final_url'] = final_url
        result['status'] = 'Active'
        result['status_code'] = data.status_code
        result['response_time'] = response_time
        result['page_title'] = page_title
        result['page_description'] = page_description

    elif data == 'error':
        status = "Inactive"
        status_code = 'NA'
        page_title = 'NA'
        page_description = 'NA'
        result['url'] = url
        result['final_url'] = url
        result['status'] = 'Inactive'
        result['status_code'] = 'NA'
        result['response_time'] = 'N/A'
        result['page_title'] = 'NA'
        result['page_description'] = 'NA'

    print("\n")
    print(colored(f"{[status_code]}: {url}: {page_title} -> {status}", "cyan"))

    return result

@app.route('/recon', methods=['GET', 'POST'])
def recon():

    if request.method == 'POST':
        # The "Run" button has been clicked; execute the backend code
        def run_whois(onion_link, index):
            time.sleep(0.5)
            command = ["whois", "-h", "torwhois.com", onion_link]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

            if result.returncode == 0:
                output_lines = result.stdout.splitlines()
                output_lines = output_lines[:-3]
                output = '\n'.join(output_lines)
            else:
                output = f"Error: {result.stderr}"

            with open(f'recon_output/recon{index}.txt', 'w') as f:
                f.write(output)

            return output

        if not os.path.exists('recon_output'):
            os.makedirs('recon_output')
            
        with open('domains.txt', 'r') as file:
            onion_links = file.read().splitlines()

        recon_outputs = []

        for index, onion_link in enumerate(onion_links, start=1):
            whois_output = run_whois(onion_link, index)

            header_line = f"Output for {onion_link} (Domain {index}):\n"
            recon_outputs.append({
                'header': header_line,
                'output': whois_output.splitlines(),
            })

        return render_template("recon.html", recon_outputs=recon_outputs)

    else:
        # Display the form with the "Run" button
        return render_template("recon_form.html")

@app.route('/headers', methods=['GET', 'POST'])
def headers():

    if  request.method == 'POST':
        # The "Run" button has been clicked; execute the backend code

        cmd2 = "cat domains.txt 2>/dev/null | aquatone -out static/aqua_out -ports 80 -proxy socks5://127.0.0.1:9050 -http-timeout 30000 -screenshot-timeout 60000 2>/dev/null"

        print(colored("\n[+] Capturing Screenshots...", "green"))
        os.system(cmd2)
    
        def fetch_header(onion_url):
            proxies = {
                'http': 'socks5h://127.0.0.1:9050',
                'https': 'socks5h://127.0.0.1:9050'
            }
        
            try:
                onion_url = onion_url.strip()
                screenshot_filename = f"{onion_url.replace('://', '__').replace('.onion', '_onion')}__da39a3ee5e6b4b0d.png"
                screenshot_path = os.path.join(screenshot_dir, screenshot_filename)

                response = requests.get(onion_url, headers={'User-Agent': 'Mozilla/5.0'}, proxies=proxies)
                if response.status_code == 200:
                    headers = {
                        'title': onion_url,
                        'headers': response.headers,
                        'screenshot': screenshot_path,
                    }
                    domains.append(headers)
            except Exception as e:
                print(f"An error occurred for {onion_url}: {str(e)}")

        domains = []
        screenshot_dir = 'aqua_out/screenshots'

        with open('domains.txt', 'r') as file:
            onion_urls = file.read().splitlines()

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = []

            for onion_url in onion_urls:
                future = executor.submit(fetch_header, onion_url)
                futures.append(future)

            for future in as_completed(futures):
                # The result is not needed, as data is appended to the 'domains' list within the function.
                pass

        return render_template("headers.html", domains=domains)

    else:
        return render_template("headers_form.html")

@app.route('/enumeration', methods=['GET', 'POST'])
def enumeration():

    if  request.method == 'POST':
        # The "Run" button has been clicked; execute the backend code

        if not os.path.exists('ferox_log'):
            os.makedirs('ferox_log')

        with open('domains.txt', 'r') as file:
            onion_links = file.read().splitlines()

        enumeration_outputs = []

        def run_feroxbuster_for_link(onion_link, index):
            feroxbuster_output = run_feroxbuster(onion_link, index)
            enumeration_outputs.append({
                'onion_link': onion_link,
                'feroxbuster_output': feroxbuster_output
            })

        # Create a ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = []

            for index, onion_link in enumerate(onion_links, start=1):
                # Submit tasks to the executor
                future = executor.submit(run_feroxbuster_for_link, onion_link, index)
                futures.append(future)

            # Wait for all tasks to complete
            for future in as_completed(futures):
                # The result is not needed, as data is appended to the 'enumeration_outputs' list within the function.
                pass

        return render_template("enumeration.html", enumeration_outputs=enumeration_outputs)
    
    else:
        # Display the form with the "Run" button
        return render_template("enumeration_form.html")

def run_feroxbuster(onion_link, index):

    feroxbuster_command = f"feroxbuster -u {onion_link} -w wordlist.txt --proxy socks5h://127.0.0.1:9050 --threads 30 -C 404 --time-limit 40s --auto-bail -q"
    
    try:
        feroxbuster_output = subprocess.check_output(feroxbuster_command, shell=True, stderr=subprocess.STDOUT, text=True)
    except subprocess.CalledProcessError as e:
        feroxbuster_output = e.output
    
    # Filter out lines containing "404"
    filtered_output_lines = [line for line in feroxbuster_output.split('\n') if "404" not in line]

    # Combine the filtered lines back into a single string
    filtered_output = '\n'.join(filtered_output_lines)

    with open(f'ferox_log/fuzz{index}.log', 'w') as log_file:
        log_file.write(filtered_output)

    return filtered_output

SEARCH_ENGINES = {
    "ahmia":      {"url": "https://ahmia.fi/search/?q={}", "tor": False},
    "excavator":  {"url": "http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion/search/{}", "tor": True},
    "torch":      {"url": "http://torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd.onion/search?query={}", "tor": True},
    "deepsearch": {"url": "http://search7tdrcvri22rieiwgi5g46qnwsesvnubqav2xakhezv4hjzkkad.onion/result.php?search={}", "tor": True},
    "underdir":   {"url": "http://underdiriled6lvdfgiw4e5urfofuslnz7ewictzf76h4qb73fxbsxad.onion/?search={}", "tor": True},
    "onionland":  {"url": "https://onionland.io/search?q={}", "tor": False},
    "grams":      {"url": "http://grams64rarzrk7rzdaz2fpb7lehcyi7zrrf5kd6w2uoamp7jw2aq6vyd.onion/search?key={}", "tor": True},
}

_BLOCKED_DOMAINS = {
    "http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion",
    "http://ccjbylumupbwqj6ucfjpo72o4dw5rs4blby24l3qtf33we3kx5zpk7yd.onion",
    "http://4qmgm3znqd2m6foedblw4llbz3vg6eosnwjzx23wlmahuf6e2dsiqmad.onion",
}

_TOR_PROXIES = {
    'http': 'socks5h://127.0.0.1:9050',
    'https': 'socks5h://127.0.0.1:9050',
}

_ONION_RE = re.compile(r'https?://[^\s"\'<>]+\.onion')


def _query_ahmia(search_url):
    """Fetch Ahmia and return list of {title, description, link} dicts."""
    results = []
    try:
        resp = requests.get(search_url, timeout=30, headers={'User-Agent': 'Mozilla/5.0'})
        soup = BeautifulSoup(resp.text, 'html.parser')
        for item in soup.select('li.result'):
            a_tag = item.select_one('h4 a') or item.select_one('a')
            if not a_tag:
                continue
            href = a_tag.get('href', '')
            onion_match = _ONION_RE.search(href) or _ONION_RE.search(str(item))
            if not onion_match:
                continue
            link = urllib.parse.urlparse(onion_match.group(0))
            base = f"{link.scheme}://{link.netloc}"
            if base in _BLOCKED_DOMAINS:
                continue
            title = a_tag.get_text(strip=True) or base
            desc_tag = item.select_one('p')
            description = desc_tag.get_text(strip=True) if desc_tag else ''
            results.append({'title': title, 'description': description, 'link': base})
    except Exception as e:
        print(f"ahmia query failed: {e}")
    return results


def _query_engine_generic(engine_name, search_url, use_tor):
    """Fetch any engine and return list of {title, description, link} dicts (URL-only, no rich parsing)."""
    results = []
    try:
        proxy_cfg = _TOR_PROXIES if use_tor else None
        resp = requests.get(search_url, proxies=proxy_cfg, timeout=30,
                            headers={'User-Agent': 'Mozilla/5.0'})
        seen = set()
        for lnk in _ONION_RE.findall(resp.text):
            parts = urllib.parse.urlparse(lnk)
            base = f"{parts.scheme}://{parts.netloc}"
            if base not in seen and base not in _BLOCKED_DOMAINS:
                seen.add(base)
                results.append({'title': base, 'description': '', 'link': base})
    except Exception as e:
        print(f"{engine_name} query failed: {e}")
    return results


@app.route("/search", methods=["GET", "POST"])
def search():
    tor_up = is_tor_available()
    entry_node, exit_node = get_last_entry_exit_relay() if tor_up else ({}, {})
    keywords = request.form.get("keywords")

    if keywords is None:
        message = "capNcook|"
        return render_template("index.html", entry_node=entry_node, exit_node=exit_node,
                               tor_available=tor_up, message=message)

    encoded_keywords = urllib.parse.quote(keywords.encode("utf-8"))

    # Filter engines: skip Tor-only engines when Tor is not running
    selected_engine = request.form.get("search_engine", "all")
    engines_to_query = {
        name: cfg for name, cfg in SEARCH_ENGINES.items()
        if (selected_engine in ("all", name)) and (not cfg["tor"] or tor_up)
    }

    # If the selected engine requires Tor and Tor is down, fall back to clearnet engines
    tor_fallback = False
    if not engines_to_query:
        engines_to_query = {
            name: cfg for name, cfg in SEARCH_ENGINES.items()
            if not cfg["tor"]
        }
        tor_fallback = True
        print(colored(f"[!] '{selected_engine}' requires Tor (offline) — falling back to clearnet engines\n", "red"))
    elif not tor_up:
        print(colored("[!] Tor not available — skipping .onion engines\n", "red"))

    print(colored("[+] Searching engines in parallel... \n", "yellow"))

    def query_one(engine_name, cfg):
        url = cfg["url"].format(encoded_keywords)
        if engine_name == "ahmia":
            return _query_ahmia(url)
        return _query_engine_generic(engine_name, url, cfg["tor"])

    all_results = []
    seen_domains = set()

    with ThreadPoolExecutor(max_workers=max(len(engines_to_query), 1)) as executor:
        futures = {executor.submit(query_one, name, cfg): name for name, cfg in engines_to_query.items()}
        for future in as_completed(futures):
            for item in future.result():
                domain = item['link']
                if domain not in seen_domains:
                    seen_domains.add(domain)
                    all_results.append(item)

    # Persist plain domains for other tools
    with open('domains.txt', 'w') as f:
        f.write('\n'.join(r['link'] for r in all_results) + ('\n' if all_results else ''))

    print(colored(f"[-] Done! Found {len(all_results)} unique domains.", "blue"))

    if tor_fallback:
        message = f"Domains Listed for {keywords} (Tor offline — showing clearnet results only)|"
    else:
        message = f"Domains Listed for {keywords}|"
    return render_template("index.html", entry_node=entry_node, exit_node=exit_node,
                           tor_available=tor_up, message=message, domain_links=all_results)

@app.route('/run', methods=['POST'])
def run():
    # Legacy route — forms now POST directly to their own routes.
    return redirect(request.referrer or url_for('index'))

@app.route('/refresh/<functionality>', methods=['GET'])
def refresh(functionality):

    if functionality == 'onion_check':
        return redirect(url_for('onion_check'))
    elif functionality == 'recon':
        return redirect(url_for('recon'))
    elif functionality == 'headers':
        return redirect(url_for('headers'))
    elif functionality == 'enumeration':
        return redirect(url_for('enumeration'))
    else:
        # Handle the case where 'functionality' doesn't match any known value
        return redirect(url_for('index'))

if __name__ == "__main__":

    app.run(host='0.0.0.0')
