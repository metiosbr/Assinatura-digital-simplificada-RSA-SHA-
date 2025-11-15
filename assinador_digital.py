from math import gcd

def codificar(msg):
    mensagem = msg.upper()
    alfabeto = {}
    for i in range(26):
        letra = chr(i+65)
        valor = i+2 
        alfabeto[letra] = valor
    alfabeto[" "] = 28
    mensagem_codificada = []
    for letra in mensagem:
        if letra in alfabeto:
            valor_codificado = alfabeto[letra]
            mensagem_codificada.append(valor_codificado)
    return mensagem_codificada

def decodificar(codigo):
    alfabeto_reverso = {}
    for i in range(26):
        letra = chr(i+65)
        valor = i+2
        alfabeto_reverso[valor] = letra
    alfabeto_reverso[28] = " "
    mensagem_decodificada = []
    for cod in codigo:
        caractere = alfabeto_reverso.get(cod, "?")
        mensagem_decodificada.append(caractere)
    return "".join(mensagem_decodificada)

#funções matemáticas
def modular(base, exp, mod):
    resultado = 1
    base = base % mod
    while exp > 0:
        if exp % 2 == 1:
            resultado = (resultado * base) % mod
        exp = exp >> 1 
        base = (base*base) % mod
    return resultado

def inverso_modular(e, phi):
    if gcd(e, phi) != 1:
        raise Exception("Inverso modular não existe (e e phi não são co-primos)")

    A1, A2, A3 = 1, 0, phi
    B1, B2, B3 = 0, 1, e

    while B3 != 0:
        if B3 == 1:
            return B2 % phi  
        q = A3 // B3
        T1, T2, T3 = A1 - q * B1, A2 - q * B2, A3 - q * B3
        A1, A2, A3 = B1, B2, B3
        B1, B2, B3 = T1, T2, T3
    raise Exception("Não encontrou o inverso modular (erro no algoritmo)")

def eh_primo(n):
    if n < 2:
        return False
    for i in range(2, int(n**0.5) + 1):
        if n % i == 0:
            return False
    return True

#versão simplificada do SHA
def sha256(mensagem: str) -> int:
    dados = mensagem.encode('utf-8')
    h = [0x6a, 0xbb, 0x3c, 0xd5]
    K = [0x42, 0x8a, 0x2f, 0x98]
    for byte in dados:
        a, b, c, d = h
        for k in K:
            temp = (a ^ b ^ c ^ d ^ byte ^ k) & 0xFF
            a, b, c, d = b, c, d, temp
        h = [(x + y) & 0xFF for x, y in zip(h, [a, b, c, d])]
    return (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]


#gerador de chaves pública e privada para o usuário
def chaves():
    p = int(input('Digite um número primo p: '))
    q = int(input('Digite um número primo q: '))
    
    if not eh_primo(p) or not eh_primo(q):
        print("p e q devem ser primos!")
        return
    
    n = p*q
    phi = (p-1) * (q-1)
    
    #Como o valor de e precisa ser co-primo de phi, basta multiplicarmos o valor p*q - que é o valor de n
    e = n
    if gcd(e, phi) != 1:
        print(f"e não co-primo de {phi}")
        return

    #O n precisa ser maior ou igual a 28 para funcionar, ou seja, não posso escolher primo pequenos
    if n <= 28:
        print(f'Atenção: n é pequeno, só serve para criptografar letras, não hashes grandes.')

    with open("chave_publica.txt", "w") as f:
        f.write(f"{e},{n}")
    print("Chave pública salva em 'chave_publica.txt'")
    
    try:
        d = inverso_modular(e, phi)
        with open("chave_privada.txt", "w") as f:
            f.write(f"{d},{n}")
        print("Chave privada salva em 'chave_privada.txt'")
        print(f"Chave privada: d = {d}, n = {n}")
    except Exception as e:
        print(f"Erro ao calcular chave privada: {e}")


#processo de assinatura do usuário
def assinar_mensagem():
    msg = input("Digite a mensagem que deseja assinar: ")
    try:
        d, n = map(int, input("Digite a chave privada (d,n): ").split(","))
    except ValueError:
        print("Chave privada inválida.")
        return

    h = sha256(msg)
    print(f"Hash (int) = {h}")
    assinatura = modular(h, d, n)
    print(f"Assinatura (h^d mod n) = {assinatura}")

    with open("assinatura.txt", "w") as f:
        f.write(str(assinatura))
    print(f"Assinatura gerada: {assinatura}")
    print("Assinatura salva em 'assinatura.txt'")


#verificação da identidade do usuário. Aqui temos duas condições para identificar o usuário: 
# primeiro é verificada a mensagem e logo após verificamos sua chave pública, se não bater com a chave privada ou a mensagem não estiver correta, vai dar inválido.
def verificar_assinatura():
    msg = input("Digite a mensagem original: ")
    try:
        e, n = map(int, input("Digite a chave pública (e,n): ").split(","))
    except ValueError:
        print("Chave pública inválida.")
        return

    try:
        with open("assinatura.txt", "r") as f:
            assinatura = int(f.read().strip())
    except FileNotFoundError:
        print("Arquivo 'assinatura.txt' não encontrado.")
        return
    except ValueError:
        print("Assinatura no arquivo não é um número válido.")
        return

    h = sha256(msg)
    verificado = modular(assinatura, e, n)

    print(f"Hash original = {h}")
    print(f"Hash (h % n) = {h % n}")
    print(f"Hash Verificado = {verificado}")

    if verificado == (h % n):
        print("\n--- Assinatura VÁLIDA! ---")
    else:
        print("\n--- Assinatura INVÁLIDA! ---")

#apenas um menu simples para interação com o usuário
def opcao():
    while True:
        print("\n--- MENU ---")
        print("1 - Gerar chave pública e privada")
        print("2 - Assinar mensagem")
        print("3 - Verificar assinatura")
        print("4 - Sair")
        choice = input("Opção:").strip()
        
        if choice == "1":
            chaves()
        elif choice == "2":
            assinar_mensagem()
        elif choice == "3":
            verificar_assinatura()
        elif choice == "4":
            print("Saindo...")
            break   
        else:
            print("Opção inválida.")
            
        back = input("\nVoltar ao menu? (s/n): ").strip().lower()
        if back != "s":
            print("Saindo...")
            break

if __name__ == "__main__":
    opcao()