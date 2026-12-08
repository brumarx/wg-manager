# Rede de casa: notas de configuração

As senhas não estão aqui. Estão num ficheiro cifrado com GPG, fora do git, em `~/.secrets/rede.gpg` no Pi.

## Topologia

```
Internet → box do operador (Wi-Fi próprio, rede 192.168.100.x)
         → MikroTik hEX S em DMZ (WAN 192.168.100.2)
         → LAN 192.168.1.0/24
             ether2 → casa da avó (Archer C6)
             ether3 → TP-Link RE315 (exterior)
             ether4 → switch do 3.º andar (Pi, Asus, TP-Link do quarto…)
             ether5 → livre (reservada para um ponto de acesso no 1.º andar)
```

O Wi-Fi da box fica fora do MikroTik e usa o mesmo nome que o Wi-Fi da casa.
Fica ligado até haver um ponto de acesso no 1.º andar ligado à `ether5`.

## Pontos de acesso e canais (afinados a 2026-12-08)

| Aparelho | Local | 2,4 GHz | 5 GHz | Notas |
|---|---|---|---|---|
| Asus RT-AC68U | 3.º andar | canal 1, 20 MHz | canal 36, 80 MHz | modo AP, WPS desligado; firmware 386_51733 |
| TP-Link RE315 | exterior | canal 6, 20 MHz | canal 100, 80 MHz | modo AP |
| TP-Link TL-WA850RE (OpenWrt 18.06) | quarto | canal 6, 20 MHz | não tem | WPA2-AES; sem firmware mais recente |
| Archer C6 | casa da avó | canal 11, 20 MHz | canal 44, 80 MHz | rede com nome próprio; WPS desligado |
| Box do operador | 1.º andar | canal 1, 20 MHz | automático | WPA2-AES |

Todos os pontos de acesso usam WPA2-PSK com AES.

## Câmara Anyka (firmware alternativo)

A câmara trava às vezes, porque o processo `rtsp` deixa de responder.
A correção corre na própria câmara: `/etc/jffs2/custom.sh` (cópia em
`camera-anyka-custom.sh`). Esse ficheiro substitui o arranque de fábrica e faz o seguinte:

- arranca a interface web e o servidor RTSP, e acerta a hora por NTP;
- testa o RTSP a cada 30 s: à 2.ª falha reinicia o `rtsp`, à 4.ª reinicia a câmara;
- reinicia a câmara uma vez por dia.

Para enviar um ficheiro novo para a câmara:
`curl --user root: -T ficheiro ftp://<ip-da-camera>/etc/jffs2/custom.sh`.
O BusyBox desta câmara é antigo e usa `timeout -t N`.

## MikroTik do RJ

`rj-restaurar.rsc` repõe o túnel WireGuard para Portugal depois de um reset.
Antes de o usar, troca `<IP_PUBLICO_PT>` pelo IP público de casa.

## Como escolher canais (feito a 2026-12-08)

Os canais escolhem-se a partir de pesquisas de redes vizinhas feitas pelos próprios aparelhos:
- OpenWrt: `iw dev wlan0 scan`;
- TP-Link: instrução `wlan scan 2g`, depois `wlan scanStatus 2g` e leitura do bloco 34.

No 2,4 GHz usam-se só os canais 1, 6 e 11, com 20 MHz. Aparelhos que se ouvem uns aos outros ficam em canais diferentes.

O Asus ficou encravado (745 processos presos à espera da flash). Nem o `reboot` nem o `reboot -f` o reiniciaram.
Reiniciou com `echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger` por SSH.

Firmware do Asus atualizado de 386_51720 para 386_51733 a 2026-12-08, pelo atualizador do próprio router (`/usr/sbin/webs_upgrade.sh` por SSH).
Este atualizador descarrega o ficheiro da ASUS e confirma a assinatura antes de gravar.
