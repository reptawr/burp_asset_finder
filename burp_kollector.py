# Import Burp Suite interfaces
from burp import IBurpExtender
from burp import IHttpListener
# Import for regex
import re
# Import for thread-safe data structures (good practice)
from java.util import HashSet

class BurpExtender(IBurpExtender, IHttpListener):

    def registerExtenderCallbacks(self, callbacks):
        # Set our extension name
        callbacks.setExtensionName("Asset Hunter")
        
        # Get helper objects
        self.helpers = callbacks.getHelpers()
        self.stdout = callbacks.getStdout()
        
        # We use a 'set' to store unique findings
        self.found_domains = HashSet()
        self.found_ips = HashSet()
        
        # Register ourselves as an HTTP listener
        callbacks.registerHttpListener(self)
        
        self.stdout.println("--- Asset Hunter Loaded ---")
        self.stdout.println("This extension will passively find domains and IPs in responses.")

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        # We only care about responses (not requests)
        if not messageIsRequest:
            # Get the response bytes
            responseBytes = messageInfo.getResponse()
            
            # Get response info (headers, body, etc.)
            responseInfo = self.helpers.analyzeResponse(responseBytes)
            
            # Get the body of the response and convert it to a string
            # This handles cases where the body might be None
            bodyOffset = responseInfo.getBodyOffset()
            if bodyOffset:
                responseBody = self.helpers.bytesToString(responseBytes[bodyOffset:])
            else:
                responseBody = ""
            
            # --- Regex patterns ---
            # Basic regex for IPv4 addresses
            ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
            
            # A more specific regex for domain names 
            # (avoids matching simple 'file.js' or 'image.png')
            domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}\b')

            # --- Find and Report ---
            
            # Find all IPs
            for ip in ip_pattern.findall(responseBody):
                # Use the thread-safe 'add' method. If it returns True, 
                # it's a new item.
                if self.found_ips.add(ip):
                    self.stdout.println("[IP] Found new IP: " + ip)
                    
            # Find all Domains
            for domain in domain_pattern.findall(responseBody):
                # Ignore common false positives if necessary
                if domain.lower().endswith(('.png', '.jpg', '.gif', '.css', '.js')):
                    continue
                    
                if self.found_domains.add(domain):
                    self.stdout.println("[Domain] Found new domain: " + domain)