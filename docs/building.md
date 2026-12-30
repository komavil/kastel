# kastel: build from source

The appliance is made of two images: the base ([socle-immuable-debian](https://github.com/komavil/socle-immuable-debian)) and kastel.

```sh
sudo appliance/build-appli.sh image <version> --socle <base files> --signature <GnuPG home>       # kastel image
sudo appliance/build-appli.sh livrables <version> --socle <base files> --signature <GnuPG home>   # OVA, ISO, USB image
```

Docker image (backup engine, vSphere Client plugin and Hyper-V agent included): `docker build -t kastel .`

Tests:

```sh
cd server && python3 -m pytest tests
cd engine && cargo test --release
```
