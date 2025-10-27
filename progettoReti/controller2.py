import threading
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types

class SimpleSwitch13(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch13, self).__init__(*args, **kwargs)
        self.mac_to_port = {}  # Dizionario per memorizzare la corrispondenza tra MAC address e porte
        self.datapaths = {}  # Dizionario per memorizzare i datapath
        self.stats_interval = 5  # Intervallo per raccogliere le statistiche dei porti (in secondi)
        self.threshold = 1800000 # Soglia in bit per secondo
        self.alarm = {}  # Dizionario per memorizzare gli allarmi
        self.blocked_ports = {}  # Dizionario per memorizzare le porte bloccate e la durata del blocco
        self.block_duration = 5  # Durata del blocco in secondi
        self.prev_stats = {}  # Dizionario per memorizzare le statistiche precedenti

    # Evento generato quando lo switch si connette al controller e serve per installare le regole
    # di flusso per instradare i pacchetti da inoltrare ad un indirizzo sconosciuto
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath  # Ottiene il datapath dallo switch
        ofproto = datapath.ofproto  # Ottiene il protocollo OpenFlow
        parser = datapath.ofproto_parser  # Ottiene il parser del protocollo OpenFlow

        # Installa la regola di flusso per i pacchetti che non corrispondono a nessuna regola (table-miss flow entry)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        
        self.datapaths[datapath.id] = datapath  # Memorizza il datapath
        
        self.start_port_stats_collection(datapath)  # Avvia la raccolta delle statistiche dei porti


    # Serve per aggiungere regole di flusso al datapath dello switch
    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto  # Ottiene il protocollo OpenFlow
        parser = datapath.ofproto_parser  # Ottiene il parser del protocollo OpenFlow

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]  # Crea le istruzioni per applicare le azioni
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst)  # Crea il messaggio FlowMod con buffer_id
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst)  # Crea il messaggio FlowMod senza buffer_id
        datapath.send_msg(mod)  # Invia il messaggio FlowMod al datapath


    # Evento che viene generato quando lo switch riceve un pacchetto che non puo essere instradato in modo normale 
    # (lo switch non ha una regola di flusso corrispondente nella sua tabella di instradamento).
    # In questo metodo, viene gestito il flooding del pacchetto verso tutti i porti eccetto quello di ingresso e 
    # vengono installate regole di flusso per instradare futuri pacchetti tra le stesse coppie di indirizzi MAC.
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        # Se si verifica questo caso, potresti voler aumentare 
        # il "miss_send_length" del tuo switch
        if ev.msg.msg_len < ev.msg.total_len:
            self.logger.debug("pacchetto troncato: solo %s di %s byte",
                              ev.msg.msg_len, ev.msg.total_len)
        msg = ev.msg  # Ottiene il messaggio

        datapath = msg.datapath  # Ottiene il datapath dal messaggio
        ofproto = datapath.ofproto  # Ottiene il protocollo OpenFlow
        parser = datapath.ofproto_parser  # Ottiene il parser del protocollo OpenFlow
        in_port = msg.match['in_port']  # Ottiene la porta di ingresso dal messaggio

        pkt = packet.Packet(msg.data)  # Crea un oggetto packet con i dati del messaggio
        eth = pkt.get_protocols(ethernet.ethernet)[0]  # Ottiene il protocollo Ethernet dal pacchetto

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            # Ignora i pacchetti LLDP
            return
        dst = eth.dst  # Ottiene l'indirizzo MAC di destinazione
        src = eth.src  # Ottiene l'indirizzo MAC di origine

        dpid = datapath.id  # Ottiene l'identificativo del datapath
        self.mac_to_port.setdefault(dpid, {})  # Inizializza il dizionario mac_to_port per il datapath se non esiste

        #self.logger.info("packet in %s %s %s %s", dpid, src, dst, in_port)

        # Impara un indirizzo MAC per evitare il flooding la prossima volta
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]  # Ottiene la porta di uscita dall'indirizzo MAC di destinazione
        else:
            out_port = ofproto.OFPP_FLOOD  # Se l'indirizzo MAC di destinazione non e conosciuto, utilizza il flooding

        actions = [parser.OFPActionOutput(out_port)]  # Crea l'azione per inviare il pacchetto alla porta di uscita

        # Installa una regola di flusso per evitare packet_in la prossima volta
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)  # Crea la corrispondenza per la regola di flusso
            # Verifica se abbiamo un buffer_id valido, in caso affermativo evita di inviare sia
            # flow_mod che packet_out
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)  # Aggiunge la regola di flusso con buffer_id
                return
            else:
                self.add_flow(datapath, 1, match, actions)  # Aggiunge la regola di flusso senza buffer_id
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data  # Se non c'e un buffer_id, ottiene i dati del messaggio

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)  # Crea il messaggio PacketOut
        datapath.send_msg(out)  # Invia il messaggio PacketOut al datapath


    # Evento che viene generato quando lo switch risponde con le statistiche dei singoli porti. 
    # In questo metodo, viene calcolata la velocita di trasferimento dei dati su ciascun porto e, 
    # se supera una soglia prestabilita, il traffico viene bloccato sul porto corrispondente. 
    # Inoltre, viene pianificata la riattivazione del traffico dopo un certo periodo di tempo.
    # (StatsRequest e StatsReply sono cumulative quindi per ottenere il risultato in ogni intervallo di tempo devo
    # fare (new-previus)/interval)
    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        body = ev.msg.body  # Ottiene il corpo del messaggio di risposta
        for stat in body:
            dpid = ev.msg.datapath.id  # Ottiene l'identificativo del datapath
            port_no = stat.port_no  # Identificativo del porto fisico dello switch
            current_rx_bytes = stat.rx_bytes  # Byte ricevuti attuali
            current_tx_bytes = stat.tx_bytes  # Byte trasmessi attuali

            # Controlla se abbiamo statistiche precedenti memorizzate
            if (dpid, port_no) in self.prev_stats:
                # Calcola la differenza in byte dall'ultima raccolta di statistiche
                prev_rx_bytes, prev_tx_bytes = self.prev_stats[(dpid, port_no)]
                rx_bytes_diff = current_rx_bytes - prev_rx_bytes
                tx_bytes_diff = current_tx_bytes - prev_tx_bytes

                # Calcola la velocita di trasferimento in bit per secondo
                rx_throughput = (rx_bytes_diff * 8) / self.stats_interval
                tx_throughput = (tx_bytes_diff * 8) / self.stats_interval

                # Aggiorna le statistiche precedenti con i valori attuali
                self.prev_stats[(dpid, port_no)] = (current_rx_bytes, current_tx_bytes)
            else:
                # Se non ci sono statistiche precedenti, inizializzale con i valori attuali
                self.prev_stats[(dpid, port_no)] = (current_rx_bytes, current_tx_bytes)
                rx_throughput = 0
                tx_throughput = 0

            # Elabora la velocita di trasferimento e prendi azioni basate sulla soglia, simile al tuo codice esistente
            if rx_throughput > self.threshold or tx_throughput > self.threshold:
                self.alarm[(dpid, port_no)] = True
                self.block_traffic(dpid, port_no)  # Blocca il traffico se la soglia e superata
                self.blocked_ports[(dpid, port_no)] = True
            else:
                self.alarm[(dpid, port_no)] = False
             #   self.logger.info("Ma non è il nostro caso1")
                # Controlla se il porto e gia bloccato, e in tal caso, sbloccalo
                if (dpid, port_no) in self.blocked_ports and self.blocked_ports[(dpid, port_no)]:
                    self.blocked_ports[(dpid, port_no)] = False
                    self.unblock_traffic(dpid, port_no)
               #     self.logger.info("Ma non è il nostro caso2")

        #    self.logger.info(
          #      "Switch: %s, Port %d: RX Throughput=%d bps, TX Throughput=%d bps, alarm=%d,Threshhold=%d,interval=%d" % (
           #         dpid, port_no, rx_throughput, tx_throughput, self.alarm[(dpid, port_no)],self.threshold,self.stats_interval))

    def block_traffic(self, dpid, port):
        datapath = self.datapaths.get(dpid)
        if datapath is None:
            return

        ofproto = datapath.ofproto  # Ottiene il protocollo OpenFlow
        parser = datapath.ofproto_parser  # Ottiene il parser del protocollo OpenFlow

        # Crea una corrispondenza per i pacchetti in arrivo sulla porta specificata
        match = parser.OFPMatch(in_port=port)

        # Azione per inviare il pacchetto al controller senza buffering
        #actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]

        actions = []  # Nessuna azione (blocca il traffico)

        # Istruzione per applicare le azioni
        instructions = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]

        # Installa una regola di flusso con alta priorita per bloccare i pacchetti in arrivo sulla porta specificata
        flow_mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=2000,  # Priorita piu alta rispetto alle regole di instradamento normali
            match=match,
            instructions=instructions
        )

        datapath.send_msg(flow_mod)  # Invia il messaggio FlowMod al datapath
        self.logger.info("Bloccando il traffico dalla porta %d sullo switch %s", port, dpid)


    def unblock_traffic(self, dpid, port):
      #  self.logger.info("SBloccando")
        datapath = self.datapaths.get(dpid)
        if datapath is None:
            return

        ofproto = datapath.ofproto  # Ottiene il protocollo OpenFlow
        parser = datapath.ofproto_parser  # Ottiene il parser del protocollo OpenFlow

        # Crea una corrispondenza per i pacchetti in arrivo sulla porta specificata
        match = parser.OFPMatch(in_port=port)

        # Azione per instradare i pacchetti normalmente (inviarli alla porta di uscita corretta)
        actions = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]

        # Istruzione per applicare le azioni
        instructions = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]

        # Installa una regola di flusso con alta priorita per instradare i pacchetti in arrivo sulla porta specificata
        flow_mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=2000,  # Priorita piu alta rispetto alle regole di instradamento normali
            match=match,
            instructions=instructions
        )

        datapath.send_msg(flow_mod)  # Invia il messaggio FlowMod al datapath
        self.logger.info("Sbloccando il traffico dalla porta %d sullo switch %s",port, dpid)


    # Avvia la raccolta periodica delle statistiche dei porti.
    def start_port_stats_collection(self, datapath):
        threading.Timer(self.stats_interval, self.collect_port_stats, args=[datapath]).start()  # Avvia un timer per raccogliere le statistiche dei porti


    # Invia una richiesta allo switch per ottenere le statistiche dei singoli porti e programma la successiva raccolta di statistiche.
    def collect_port_stats(self, datapath):
        ofproto = datapath.ofproto  # Ottiene il protocollo OpenFlow
        parser = datapath.ofproto_parser  # Ottiene il parser del protocollo OpenFlow

        # Richiede le statistiche dei porti
        req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req)  # Invia il messaggio di richiesta delle statistiche dei porti al datapath

        # Pianifica la prossima raccolta delle statistiche dei porti
        self.start_port_stats_collection(datapath)  # Avvia nuovamente la raccolta delle statistiche
