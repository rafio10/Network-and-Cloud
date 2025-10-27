import threading
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types
import smtplib
from email.mime.text import MIMEText

class SimpleSwitch13(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch13, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.stats_interval = 5
        self.previous_stats = {}
        self.throughput_threshold = 1800000  # 1.8 Mbps
        self.alerts = {}
        
        # Whitelist e Blacklist
        self.whitelist = set(['00:00:00:00:00:02'])  # MAC di H2
        self.blacklist = set(['00:00:00:00:00:05'])  # Esempio di MAC bloccato
        
        # Configurazione email per le notifiche
        self.email_sender = 'your_email@example.com'
        self.email_password = 'your_email_password'
        self.email_recipient = 'recipient@example.com'
        self.smtp_server = 'smtp.gmail.com'
        self.smtp_port = 587

        # Avvia il thread di monitoraggio
        self.monitor_thread = threading.Thread(target=self.monitor_traffic)
        self.monitor_thread.start()

    def monitor_traffic(self):
        while True:
            for dp in self.datapaths.values():
                self._request_stats(dp)
            self.threads.hub.sleep(self.stats_interval)

    def _request_stats(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        
        self.datapaths[datapath.id] = datapath

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        dst = eth.dst
        src = eth.src

        # Controlla whitelist e blacklist
        if src in self.whitelist:
            # Permetti sempre il traffico dalla whitelist
            actions = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]
            match = parser.OFPMatch(eth_src=src)
            self.add_flow(datapath, 2, match, actions)
            return
        elif src in self.blacklist:
            # Blocca sempre il traffico dalla blacklist
            actions = []  # Nessuna azione significa drop
            match = parser.OFPMatch(eth_src=src)
            self.add_flow(datapath, 2, match, actions)
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            else:
                self.add_flow(datapath, 1, match, actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def handle_port_stats_reply(self, ev):
        stats_body = ev.msg.body
        for port_stat in stats_body:
            switch_id = ev.msg.datapath.id
            port_id = port_stat.port_no
            current_rx_bytes = port_stat.rx_bytes
            current_tx_bytes = port_stat.tx_bytes

            if (switch_id, port_id) in self.previous_stats:
                previous_rx, previous_tx = self.previous_stats[(switch_id, port_id)]
                diff_rx = current_rx_bytes - previous_rx
                diff_tx = current_tx_bytes - previous_tx
                rx_throughput = (diff_rx * 8) / self.stats_interval
                tx_throughput = (diff_tx * 8) / self.stats_interval
                self.previous_stats[(switch_id, port_id)] = (current_rx_bytes, current_tx_bytes)
            else:
                self.previous_stats[(switch_id, port_id)] = (current_rx_bytes, current_tx_bytes)
                rx_throughput = 0
                tx_throughput = 0

            if rx_throughput > self.throughput_threshold or tx_throughput > self.throughput_threshold:
                if not self.alerts.get((switch_id, port_id), False):
                    self.alerts[(switch_id, port_id)] = True
                    self.block_traffic(switch_id, port_id)
                    self.send_alert_email(switch_id, port_id, rx_throughput, tx_throughput)
            else:
                self.alerts[(switch_id, port_id)] = False

            self.logger.info(
                "Switch: %d, Port %d: RX Throughput=%d bps, TX Throughput=%d bps, ALARM=%d" % (
                    switch_id, port_id, rx_throughput, tx_throughput, int(self.alerts[(switch_id, port_id)]))
            )

    def block_traffic(self, switch_id, port_id):
        datapath = self.datapaths[switch_id]
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch(in_port=port_id)
        actions = []  # Nessuna azione significa drop
        self.add_flow(datapath, 3, match, actions)  # Priorità più alta per bloccare

        self.logger.info(f"Traffico bloccato su Switch {switch_id}, Porta {port_id}")

    def send_alert_email(self, switch_id, port_id, rx_throughput, tx_throughput):
        subject = f"Allarme DoS - Switch {switch_id}, Porta {port_id}"
        body = f"Rilevato potenziale attacco DoS:\n\n" \
               f"Switch: {switch_id}\n" \
               f"Porta: {port_id}\n" \
               f"RX Throughput: {rx_throughput} bps\n" \
               f"TX Throughput: {tx_throughput} bps\n\n" \
               f"Il traffico su questa porta è stato bloccato."

        msg = MIMEText(body)
        msg['Subject'] = subject
        msg['From'] = self.email_sender
        msg['To'] = self.email_recipient

        try:
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.email_sender, self.email_password)
                server.send_message(msg)
            self.logger.info(f"Email di allarme inviata per Switch {switch_id}, Porta {port_id}")
        except Exception as e:
            self.logger.error(f"Errore nell'invio dell'email: {str(e)}")