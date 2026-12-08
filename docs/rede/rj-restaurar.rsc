# Restaurar o MikroTik do RJ (depois de reset para a configuração de fábrica)
# Colar no WinBox -> New Terminal. RouterOS 7.

# 1) Túnel WireGuard para Portugal
/interface wireguard add name=wg-pt listen-port=51821 comment="Tunel Portugal"
/interface wireguard peers add interface=wg-pt name=portugal comment="MikroTik Portugal" \
    public-key="jz/zTX1FzdUwp3JKQC02LBnz+tiBFWHm+TIHcWsIcGE=" \
    endpoint-address=<IP_PUBLICO_PT> endpoint-port=51820 \
    allowed-address=10.8.0.0/24,192.168.1.0/24 persistent-keepalive=25s
/ip address add address=10.8.0.20/24 interface=wg-pt
/ip route add dst-address=192.168.1.0/24 gateway=wg-pt comment="LAN Portugal via WireGuard"
/interface list member add list=LAN interface=wg-pt

# 2) Mostrar a chave pública nova (enviar este texto ao Bruno)
:put ("CHAVE PUBLICA RJ: " . [/interface wireguard get wg-pt public-key])

# 3) Rede local de volta para 192.168.10.x (como era antes)
#    ATENCAO: o WinBox desliga aqui; voltar a ligar pelo endereço MAC.
/ip pool set [find name=default-dhcp] ranges=192.168.10.10-192.168.10.254
/ip dhcp-server network set [find address=192.168.88.0/24] address=192.168.10.0/24 gateway=192.168.10.1 dns-server=192.168.10.1
/ip dns static set [find name=router.lan] address=192.168.10.1
/ip address set [find address="192.168.88.1/24"] address=192.168.10.1/24
