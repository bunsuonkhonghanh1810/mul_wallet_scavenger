import axios from 'axios';
import fs from 'fs';
import path from 'path';
import { BlockfrostProvider, MeshWallet, mnemonicToEntropy } from "@meshsdk/core";
import { Bip32PrivateKey } from '@emurgo/cardano-serialization-lib-nodejs';

// Đọc biến môi trường từ file .env
const MNEMONIC = process.env.MNEMONIC!;
const AMOUNT_ACCOUNT = Number(process.env.AMOUNT_ACCOUNT || 10);
const ACCOUNT_INDEX_START = Number(process.env.ACCOUNT_INDEX_START || 0);
const BLOCKFROST_API_KEY = process.env.BLOCKFROST_API_KEY!;
const BASE_URL = process.env.BASE_URL || "https://scavenger.prod.gd.midnighttge.io";

const HARDENED = 0x80000000;
const OUTPUT_DIR = "./wallets";

async function main() {
  // Tạo thư mục lưu file JSON nếu chưa có
  if (!fs.existsSync(OUTPUT_DIR)) {
    fs.mkdirSync(OUTPUT_DIR);
  }

  const blockfrostProvider = new BlockfrostProvider(BLOCKFROST_API_KEY);
  const tandc = await axios.get(`${BASE_URL}/TandC`);

  const entropyHex = mnemonicToEntropy(MNEMONIC);
  const entropy = Buffer.from(entropyHex, "hex");
  const pwd = new Uint8Array();

  for (let index = ACCOUNT_INDEX_START; index < ACCOUNT_INDEX_START + AMOUNT_ACCOUNT; index++) {
    const meshWallet = new MeshWallet({
      networkId: 1,
      accountIndex: index,
      fetcher: blockfrostProvider,
      submitter: blockfrostProvider,
      key: {
        type: "mnemonic",
        words: MNEMONIC.split(" "),
      },
    });

    // Lấy địa chỉ ví
    const address = await meshWallet.getChangeAddress();

    // Ký thông điệp Terms & Conditions
    const signature = await meshWallet.signData(
      Buffer.from(tandc?.data?.message).toString("utf-8")
    );

    // Sinh public key
    const rootKey = Bip32PrivateKey.from_bip39_entropy(entropy, pwd);
    const accountKey = rootKey
      .derive(1852 | HARDENED)
      .derive(1815 | HARDENED)
      .derive(index | HARDENED);
    const paymentKey = accountKey.derive(0).derive(0);
    const pubKeyHex = Buffer
      .from(paymentKey.to_public().to_raw_key().as_bytes())
      .toString("hex");

    // Gửi đăng ký tới server
    const { data } = await axios.post(`${BASE_URL}/register/${address}/${signature.signature}/${pubKeyHex}`, {});

    // Tạo object theo format yêu cầu
    const walletData = {
      registration_receipt: {
        preimage: data?.preimage,
        timestamp: data?.timestamp,
        registrationReceipt: {
          preimage: data?.preimage,
          signature: data?.signature,
          timestamp: data?.timestamp,
        },
        walletAddress: address,
        signature: signature.signature,
        publicKey: pubKeyHex,
        hash: "e3123065a9b5216658fa37e9b2132624f2e2f8eb0916a219a416c7cdc1a0948e",
        version: "1-0",
        serverSignature: data?.signature,
      },
      challenge_queue: [], // để trống, sau này có thể append thêm
    };

    // Ghi từng ví ra 1 file JSON riêng
    const filename = path.join(OUTPUT_DIR, `${address}.json`);
    fs.writeFileSync(filename, JSON.stringify(walletData, null, 2));

    console.log(`✅ Đã tạo file: ${filename}`);
  }

  console.log(`\n🎉 Hoàn tất! Đã tạo ${AMOUNT_ACCOUNT} file JSON trong thư mục ${OUTPUT_DIR}`);
}

main().catch(err => {
  console.error("❌ Lỗi:", err);
});
