#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <string.h>
#include <arpa/inet.h> /* ntoh, hton and inet_ functions */

struct route_table_entry *rtable;
int rtable_len;

#ifndef ETHERTYPE_IP
#define ETHERTYPE_IP		0x0800	/* IP protocol */
#endif

struct arp_table_entry *arp_table;
int arp_table_len;

typedef struct Bin_Trie_Node{
    struct Bin_Trie_Node *children_biti[2];
    struct route_table_entry *rtable_entry;
}Bin_Trie_Node;

typedef struct packet{
	char buff[1400];
	size_t len;
	uint32_t next_hop;
	int interface;
}packet;

int count_bits(uint32_t nr){
	int total = 0;
	for(int i = 0; i < 32; i++){
		if((nr >> i) & 1){
			total++;
		}
	}
	return total;
}

void insert(Bin_Trie_Node *root, struct route_table_entry *rtable_entry){
	Bin_Trie_Node *crt = root;

	int length_of_prefix = count_bits(ntohl(rtable_entry->mask));
	for(int i = 31; i > 31 - length_of_prefix; i--){
		// Parcurgem bit cu bit
		int get_bit = (ntohl(rtable_entry->prefix) >> i) & 1;
		if(crt->children_biti[get_bit] == NULL){
			crt->children_biti[get_bit] = calloc(1, sizeof(Bin_Trie_Node));
		}
		crt = crt->children_biti[get_bit];
	}
	crt->rtable_entry = rtable_entry;
}

struct route_table_entry *get_best_route(Bin_Trie_Node *root, uint32_t ip_dest) {
	/* TODO 2.2: Implement the LPM algorithm */
	/* We can iterate through rtable for (int i = 0; i < rtable_len; i++). Entries in
	 * the rtable are in network order already */
	struct route_table_entry *found_best = root->rtable_entry;
	Bin_Trie_Node *crt = root;
	for(int i = 31; i >= 0; i--){
		int get_bit = (ntohl(ip_dest) >> i) & 1;
		if(crt->children_biti[get_bit] == NULL){
			break;
		}
		else{
			crt = crt->children_biti[get_bit];
			if(crt->rtable_entry != NULL){
				found_best = crt->rtable_entry;
			}
		}
	}
	return found_best;
}

struct arp_table_entry *get_arp_entry(uint32_t given_ip) {
	/* Actualizat de la lab-ul 4
	TODO 2.4: Iterate through the ARP table and search for an entry
	 * that matches given_ip. */

	/* We can iterate thrpigh the arp_table for (int i = 0; i <
	 * arp_table_len; i++) */
	for(int i = 0; i < arp_table_len; i++){
		if(arp_table[i].ip == given_ip){
			return &arp_table[i];
		}
	}
	return NULL;
}

void send_arp_req(uint32_t ip_addr, int interface){
	char buff[1400];
	// Clear the buffer
	memset(buff, 0, 1400);

	struct ether_hdr *eth_header = (struct ether_hdr *) buff;
	// Copiez adresa MAC a interfetei router-ului in adresa mac sursa 
	get_interface_mac(interface, eth_header->ethr_shost);
	// Setez adresa mac destinatie = adresa de broadcast
	memset(eth_header->ethr_dhost, 255, 6);
	// ARP protocol
	eth_header->ethr_type = htons(0x0806);

	// Fill in the ARP header
	struct arp_hdr *arp_header = (struct arp_hdr *) (buff + sizeof(struct ether_hdr));
	arp_header->hw_type = htons(1); // Ethernet
	arp_header->hw_len = 6; // MAC
	arp_header->proto_type = htons(ETHERTYPE_IP);
	arp_header->proto_len = 4; //IPv4
	arp_header->opcode = htons(1); // Request
	// Setez MAC-ul portului
	get_interface_mac(interface, arp_header->shwa);
	// Setez IP-ul interfetei router-ului in binary
	arp_header->sprotoa = inet_addr(get_interface_ip(interface));
	// Populez cu 0 MAC-ul cautat
	memset(arp_header->thwa, 0, 6);
	// Setez IP-ul pt care vreau MAC-ul
	arp_header->tprotoa = ip_addr;
	send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buff, interface);
}

void send_arp_ans(struct ether_hdr *request_eth_header, struct arp_hdr *request_arp_header, int interface){
	char buff[1400];
	// Clear the buffer
	memset(buff, 0, 1400);

	struct ether_hdr *eth_header = (struct ether_hdr *) buff;
	// Copiez adresa MAC a interfetei router-ului in adresa mac sursa 
	get_interface_mac(interface, eth_header->ethr_shost);
	// Setez adresa mac destinatie = adresa MAC sursa al request-ului
	memcpy(eth_header->ethr_dhost, request_eth_header->ethr_shost, 6);
	// ARP protocol
	eth_header->ethr_type = htons(0x0806);

	// Fill in the ARP header
	struct arp_hdr *arp_header = (struct arp_hdr *) (buff + sizeof(struct ether_hdr));
	arp_header->hw_type = htons(1); // Ethernet
	arp_header->hw_len = 6; // MAC
	arp_header->proto_type = htons(ETHERTYPE_IP);
	arp_header->proto_len = 4; //IPv4
	arp_header->opcode = htons(2); // Reply
	// Setez MAC-ul portului
	get_interface_mac(interface, arp_header->shwa);
	// Sender IP al reply-ului = Target IP al reqest-ului
	arp_header->sprotoa = request_arp_header->tprotoa;
	// MAC-ul cautat = MAC-ul sender-ului
	memcpy(arp_header->thwa, request_arp_header->shwa, 6);
	// Setez target IP-ul reply-ului ca fiind IP-ul request-ului
	arp_header->tprotoa = request_arp_header->sprotoa;
	send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buff, interface);
}

void send_icmp(char *old_buffer, int interface, uint8_t msg_type, uint8_t subcode){
	char new_buffer[1400];
	memset(new_buffer, 0, 1400); // Clear buffer
	struct ip_hdr *old_ip_header = (struct ip_hdr *) (old_buffer + sizeof(struct ether_hdr));

	struct ether_hdr *e_header = (struct ether_hdr *)new_buffer;
	e_header->ethr_type = htons(0x0800);
	memcpy(e_header->ethr_dhost, ((struct ether_hdr *) old_buffer)->ethr_shost, 6);
	get_interface_mac(interface, e_header->ethr_shost);

	struct ip_hdr *ip_header = (struct ip_hdr *) (new_buffer + sizeof(struct ether_hdr));
	ip_header->ihl = 5;
	ip_header->ver = 4; //IPV4
	ip_header->tos = 0; // set pe 0
	ip_header->tot_len = 0; // temporar
	ip_header->id = 4; // set pe 4
	ip_header->frag = 0; // set pe 0
	ip_header->ttl = 60;
	ip_header->proto = 1; // ICMP
	ip_header->checksum = 0;
	ip_header->source_addr = inet_addr(get_interface_ip(interface));
	ip_header->dest_addr = old_ip_header->source_addr;


	struct icmp_hdr *icmp_header = (struct icmp_hdr *) (new_buffer + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
	icmp_header->mtype = msg_type;
	icmp_header->mcode = subcode;
	icmp_header->check = 0; // initial, checksum pe 0

	if(msg_type == 0){
		// Cazul Echo Reply
		struct icmp_hdr *old_icmp_header = (struct icmp_hdr *) (old_buffer + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
		icmp_header->un_t.echo_t.id = old_icmp_header->un_t.echo_t.id;
		icmp_header->un_t.echo_t.seq = old_icmp_header->un_t.echo_t.seq;
		memcpy((char *)icmp_header + sizeof(struct icmp_hdr), (char*) old_icmp_header + sizeof(struct icmp_hdr), 
		ntohs(old_ip_header->tot_len) - sizeof(struct icmp_hdr) - sizeof(struct ip_hdr));
		icmp_header->check = htons(checksum((uint16_t *) icmp_header, ntohs(old_ip_header->tot_len) - sizeof(struct ip_hdr)));
		ip_header->tot_len = old_ip_header->tot_len;
	}
	else{
		// Cazurile timeout si unreachable
		memcpy((char *)icmp_header + sizeof(struct icmp_hdr), old_ip_header, sizeof(struct ip_hdr) + 8);
		int icmp_length = sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
		icmp_header->check = htons(checksum((uint16_t *) icmp_header, icmp_length));
		ip_header->tot_len = htons(sizeof(struct ip_hdr) + icmp_length);
	}
	ip_header->checksum = htons(checksum((uint16_t *) ip_header, sizeof(struct ip_hdr)));

	if(msg_type == 0){
		send_to_link(sizeof(struct ether_hdr) + ntohs(old_ip_header->tot_len), new_buffer, interface);
	}
	else{
		send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8, new_buffer, interface);
	}
}

int main(int argc, char *argv[])
{
	char buf[1400];

	// Do not modify this line
	init(argv + 2, argc - 2);

	// Route Table
	rtable = malloc(sizeof(struct route_table_entry) * 100000);
	DIE(rtable == NULL, "rtable malloc");

	// Arp Table
	arp_table = malloc(sizeof(struct  arp_table_entry) * 100);
	DIE(arp_table == NULL, "arp_table malloc");

	rtable_len = read_rtable(argv[1], rtable);
	//arp_table_len = parse_arp_table("arp_table.txt", arp_table);

	// Trie
	Bin_Trie_Node *root = calloc(1, sizeof(Bin_Trie_Node));
	for(int i = 0; i < rtable_len; i++){
		insert(root, &rtable[i]);
	}

	queue postponed_arp_queue = create_queue();

	while (1) {

		size_t len;
		int interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

    // TODO: Implement the router forwarding logic
		struct ether_hdr *eth_header = (struct ether_hdr *) buf;

		// ARP packet
		if(eth_header->ethr_type == htons(0x0806)){
			struct arp_hdr *arp_header = (struct arp_hdr *) (buf + sizeof(struct ether_hdr));
			// Request
			if(ntohs(arp_header->opcode) == 1){
				uint32_t check_ip = inet_addr(get_interface_ip(interface));
				// Daca request-ul e pt mine
				if(arp_header->tprotoa == check_ip){
					// Trimit raspuns
					send_arp_ans(eth_header, arp_header, interface);
				}
			}
			// Reply
			else if(ntohs(arp_header->opcode) == 2){
				arp_table[arp_table_len].ip = arp_header->sprotoa;
				memcpy(arp_table[arp_table_len].mac, arp_header->shwa, 6);
				arp_table_len++;

				queue q = create_queue();
				while(!queue_empty(postponed_arp_queue)){
					packet *p = (packet*) queue_deq(postponed_arp_queue);
					// Pun pachetul in coada
					if(p->next_hop != arp_header->sprotoa){
						queue_enq(q, p);
					}
					else{
						// Am gasit MAC-ul bun
						struct ether_hdr *e_header = (struct ether_hdr *) p->buff;
						struct route_table_entry *best_route;
						best_route = get_best_route(root, ((struct ip_hdr *) (p->buff + sizeof(struct ether_hdr)))->dest_addr);
						// Rescriu ether_header-ul si trimit pachetul
						get_interface_mac(best_route->interface, e_header->ethr_shost);
						memcpy(e_header->ethr_dhost, arp_header->shwa, 6);
						send_to_link(p->len, p->buff, best_route->interface);
						free(p);
					}
				}
				// Inlocuiesc coada delayed cu coada noua
				postponed_arp_queue = q;
			}
			else{
				continue;
			}
			continue;
		}

		/* Check if we got an IPv4 packet */
		if (eth_header->ethr_type != ntohs(ETHERTYPE_IP)) {
			printf("Ignored non-IPv4 packet\n");
			continue;
		}

		struct ip_hdr *iphdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

		// Checksum
		uint16_t prev_checksum = iphdr->checksum;
		iphdr->checksum = 0;
		if(checksum((uint16_t *) iphdr, sizeof(struct ip_hdr)) != ntohs(prev_checksum)){
			continue;
		}

		// Primesc ICMP
		if(iphdr->proto == 1){
			struct icmp_hdr *icmp_header = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
			// Daca e Echo Request si destinatia e router-ul
			if(iphdr->dest_addr == inet_addr(get_interface_ip(interface)) && icmp_header->mtype == 8){
				// Echo Reply
				send_icmp(buf, interface, 0, 0);
				continue;
			}
		}

		// Find route to dest
		struct route_table_entry *best_route = get_best_route(root, iphdr->dest_addr);
		if(best_route == NULL){
			send_icmp(buf, interface, 3, 0);
			continue;
		}

		// TTL and Checksum
		if(iphdr->ttl <= 1){
			send_icmp(buf, interface, 11, 0);
			continue;
		}
		iphdr->ttl--;
		iphdr->checksum = 0;
		iphdr->checksum = htons(checksum((uint16_t *) iphdr, sizeof(struct ip_hdr)));

		struct arp_table_entry *arp_entry = get_arp_entry(best_route->next_hop);
		// Nu se cunoaste MAC-ul lui next hop
		if(arp_entry == NULL){
			// Punem pachetul in coada
			packet *p = malloc(sizeof(packet));
			p->len = len;
			p->interface = interface;
			memcpy(p->buff, buf, len);
			p->next_hop = best_route->next_hop;
			queue_enq(postponed_arp_queue, p);
			// Tin minte next hop-ul
			send_arp_req(best_route->next_hop, best_route->interface);
			continue;
		}
		get_interface_mac(best_route->interface, eth_header->ethr_shost);
		memcpy(eth_header->ethr_dhost, arp_entry->mac, 6);
		send_to_link(len, buf, best_route->interface);

    /* Note that packets received are in network order,
		any header field which has more than 1 byte will need to be conerted to
		host order. For example, ntohs(eth_hdr->ether_type). The oposite is needed when
		sending a packet on the link, */


	}
}
