# Como funciona a detecção

1. O programa lê o arquivo de log linha por linha.
2. Expressões regulares identificam linhas de `Failed password` e de `Accepted password/publickey` do SSH, extraindo data, usuário e IP de origem.
3. As falhas são agrupadas por IP.
4. Para cada IP, uma janela deslizante verifica quantas falhas ocorreram dentro do intervalo configurado (padrão: 10 minutos).
5. Se o número de falhas na janela atinge o limite configurado (padrão: 5), o IP entra na lista de alertas de possível força bruta.
6. Se o mesmo IP também teve um login aceito, o alerta recebe um destaque, porque isso pode indicar comprometimento da conta.

Limitações: o critério é simples e pode gerar falsos positivos (por exemplo, um usuário legítimo errando a senha várias vezes) ou não detectar ataques lentos e distribuídos. Ele é um ponto de partida para triagem, não uma prova definitiva de ataque.
